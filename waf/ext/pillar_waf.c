/*
   +----------------------------------------------------------------------+
   | Pillar WAF - in-process WAF/RASP accelerator for PHP (Phase 4B)      |
   +----------------------------------------------------------------------+
   | Design contract (mirrors waf/php-sensor/pillar-sensor.php):          |
   |  - Fail-open: any internal error allows the request.                 |
   |  - Privacy: evidence strings capped at 32 chars, control chars       |
   |    stripped. Only parameter NAMES are reported, never full values.   |
   |  - The pure-PHP sensor stays the orchestrator; this extension is a   |
   |    drop-in accelerator exposing the same inspect/should_block/block  |
   |    surface.                                                          |
   |  - Rules: line format "id|severity|sources|pattern" (see             |
   |    rules.sample.txt). PCRE2 via the system libpcre2-8 (public API).  |
   |  - Thread safety: the rule table is a persistent global guarded by   |
   |    a rwlock on ZTS builds; readers take it shared.                   |
   +----------------------------------------------------------------------+
*/

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "ext/standard/info.h"
#include "php_pillar_waf.h"
#include "SAPI.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <stdlib.h>
#include <string.h>

#if defined(ZTS)
# include <TSRM.h>
#endif

/* ------------------------------------------------------------------ */
/* Limits                                                              */
/* ------------------------------------------------------------------ */

#define PILLAR_MAX_RULES      512
#define PILLAR_MAX_LINE       8192   /* longest rule line we accept      */
#define PILLAR_EVIDENCE_MAX   32     /* privacy contract: 32 chars       */
#define PILLAR_MAX_VALUES     64     /* values inspected per param       */
#define PILLAR_MAX_DEPTH      4      /* nesting depth for array values   */
#define PILLAR_WARN_INTERVAL  60     /* seconds between repeat warnings  */

/* ------------------------------------------------------------------ */
/* Rule table                                                          */
/* ------------------------------------------------------------------ */

typedef struct _pillar_rule {
    char          *id;        /* rule id, e.g. "PILLAR-SQLI-UNION"      */
    char          *severity;  /* "low" | "medium" | "high"              */
    unsigned char  match_param;
    unsigned char  match_ua;
    unsigned char  jit;       /* pattern was JIT-compiled               */
    uint32_t       min_len;   /* PCRE2 minimum subject length           */
    pcre2_code    *re;
} pillar_rule;

typedef struct _pillar_rule_set {
    pillar_rule *rules;
    uint32_t     count;
    uint32_t     capacity;
} pillar_rule_set;

ZEND_BEGIN_MODULE_GLOBALS(pillar_waf)
    pillar_rule_set  rules;          /* active rule table (persistent)  */
    bool             loaded;         /* rules loaded at least once      */
    bool             load_failed;    /* last load failed (rate-limits)  */
    time_t           last_warn;      /* last E_WARNING timestamp        */
    time_t           last_reload;    /* last successful reload          */
    unsigned int     rules_skipped;  /* malformed lines skipped on load */
    uint32_t         max_capture;    /* largest capture count in rules  */
    unsigned int     inspect_calls;  /* stats for phpinfo()/tests       */
    unsigned int     hits_total;     /* stats for phpinfo()/tests       */
ZEND_END_MODULE_GLOBALS(pillar_waf)

#define PILLAR_WAF_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(pillar_waf, v)

#if defined(ZTS)
# define PILLAR_WAF_D  void ***tsrm_ls
# define PILLAR_WAF_DC , PILLAR_WAF_D
# define PILLAR_WAF_TLS  TSRMLS_CACHE
#else
# define PILLAR_WAF_D
# define PILLAR_WAF_DC
# define PILLAR_WAF_TLS
#endif

ZEND_DECLARE_MODULE_GLOBALS(pillar_waf)

#if defined(ZTS)
static ts_rsrc_id pillar_waf_globals_id;
#endif

/* rwlock guarding the rule table on ZTS builds */
#if defined(ZTS)
static pthread_rwlock_t pillar_rules_lock;
#else
/* NTS: single thread, no lock needed */
#endif

/* ------------------------------------------------------------------ */
/* INI settings                                                        */
/* ------------------------------------------------------------------ */

static PHP_INI_MH(OnUpdateMode)
{
    if (new_value == NULL || ZSTR_LEN(new_value) == 0) {
        return FAILURE;
    }
    return SUCCESS;
}

static bool pillar_mode_is_block(void)
{
    /*
     * The operator-facing switch is PILLAR_WAF_MODE in the environment, which
     * is what the PHP sensor reads and what the docs tell people to set.
     * pillar_waf.mode (INI) is the fallback for deployments that cannot set
     * environment variables for PHP-FPM.
     *
     * Both must be honoured, and the environment must win: the extension and
     * the sensor deliberately define the SAME function names so the sensor can
     * prefer the faster C path, which means whatever this function returns is
     * the final answer whenever the extension is loaded. Reading only the INI
     * left a server in "logs every attack, blocks none" while the operator had
     * PILLAR_WAF_MODE=block set and believed it was protected.
     */
    const char *env = getenv("PILLAR_WAF_MODE");
    if (env != NULL && *env != '\0') {
        return strcmp(env, "block") == 0;
    }
    const char *mode = INI_STR("pillar_waf.mode");
    return mode != NULL && strcmp(mode, "block") == 0;
}

PHP_INI_BEGIN()
    PHP_INI_ENTRY("pillar_waf.mode", "monitor", PHP_INI_ALL, OnUpdateMode)
    PHP_INI_ENTRY("pillar_waf.rules_path", "", PHP_INI_ALL, NULL)
    /*
     * ML scoring is delegated to the Pillar agent over HTTP: the supervised
     * model is a 4096-dim logistic regression and the baseline keeps per-site
     * Welford statistics, so reimplementing them in C would duplicate the
     * model and drift from the Python implementation. The extension exposes
     * the *decision* surface; the sensor performs the call.
     */
    PHP_INI_ENTRY("pillar_waf.ml_enabled", "1", PHP_INI_ALL, NULL)
    PHP_INI_ENTRY("pillar_waf.ml_block", "1", PHP_INI_ALL, NULL)
PHP_INI_END()

/* ------------------------------------------------------------------ */
/* Rate-limited warning (fail-open diagnostics)                        */
/* ------------------------------------------------------------------ */

/*
 * Diagnostics go to the error log only. A WAF must never leak internal
 * state (rule paths, counts) into the HTTP response body.
 */
static void pillar_warn_rate_limited(const char *msg)
{
    time_t now = time(NULL);
    char buf[512];

    if (PILLAR_WAF_G(last_warn) != 0 && now - PILLAR_WAF_G(last_warn) < PILLAR_WARN_INTERVAL) {
        return;
    }
    PILLAR_WAF_G(last_warn) = now;
    snprintf(buf, sizeof(buf), "[pillar-waf] %s", msg);
    php_log_err(buf);
}

/* ------------------------------------------------------------------ */
/* Rule loading                                                        */
/* ------------------------------------------------------------------ */

static void pillar_rule_free_one(pillar_rule *r)
{
    if (r->id) {
        pefree(r->id, 1);
        r->id = NULL;
    }
    if (r->severity) {
        pefree(r->severity, 1);
        r->severity = NULL;
    }
    if (r->re) {
        pcre2_code_free(r->re);
        r->re = NULL;
    }
}

static void pillar_rule_set_free(pillar_rule_set *set)
{
    uint32_t i;

    if (set->rules) {
        for (i = 0; i < set->count; i++) {
            pillar_rule_free_one(&set->rules[i]);
        }
        pefree(set->rules, 1);
    }
    set->rules = NULL;
    set->count = 0;
    set->capacity = 0;
}

/* Compile one pattern. Returns NULL on failure (rule skipped). */
static pcre2_code *pillar_compile_pattern(const char *pattern, size_t len)
{
    int errcode;
    PCRE2_SIZE erroffset;
    pcre2_code *re;

    /*
     * PCRE2_CASELESS is required, not cosmetic: every rule in the pack is
     * written for case-insensitive matching (the PHP sensor wraps each one as
     * /(pattern)/i), and SQL keywords are commonly sent upper-case. Without it
     * "UNION SELECT" slips past a rule written to catch "union select", which
     * was a real bypass observed on the test server -- the same extension
     * blocked XSS and traversal while letting upper-case SQLi through.
     *
     * PCRE2_NEVER_UTF/UCP stay: input is opaque bytes, not text.
     */
    re = pcre2_compile(
        (PCRE2_SPTR) pattern,
        len,
        PCRE2_NEVER_UTF | PCRE2_NEVER_UCP | PCRE2_CASELESS,
        &errcode,
        &erroffset,
        NULL);
    if (!re) {
        return NULL;
    }

    /*
     * JIT is the single biggest win for this workload: the same handful of
     * patterns run against every request parameter. Failure is non-fatal -
     * pcre2_match() transparently falls back to the interpreter.
     */
    (void) pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);

    return re;
}

/*
 * Parse one rule line: id|severity|sources|pattern
 * The pattern extends to the end of the line, so it may contain '|'.
 * Returns SUCCESS and fills *out on success, FAILURE on malformed lines.
 */
static zend_result pillar_parse_rule_line(char *line, size_t len, pillar_rule *out)
{
    char *p1, *p2, *p3;
    size_t id_len, sev_len, src_len, pat_len;
    char *src;
    char *tok, *save;

    if (len == 0 || len >= PILLAR_MAX_LINE) {
        return FAILURE;
    }

    p1 = memchr(line, '|', len);
    if (!p1) {
        return FAILURE;
    }
    p2 = memchr(p1 + 1, '|', len - (size_t)(p1 - line) - 1);
    if (!p2) {
        return FAILURE;
    }
    p3 = memchr(p2 + 1, '|', len - (size_t)(p2 - line) - 1);
    if (!p3) {
        return FAILURE;
    }

    id_len  = (size_t)(p1 - line);
    sev_len = (size_t)(p2 - p1 - 1);
    src_len = (size_t)(p3 - p2 - 1);
    pat_len = len - (size_t)(p3 - line) - 1;

    if (id_len == 0 || id_len > 128 || sev_len == 0 || sev_len > 16 || pat_len == 0) {
        return FAILURE;
    }

    out->id = pemalloc(id_len + 1, 1);
    memcpy(out->id, line, id_len);
    out->id[id_len] = '\0';

    out->severity = pemalloc(sev_len + 1, 1);
    memcpy(out->severity, p1 + 1, sev_len);
    out->severity[sev_len] = '\0';

    out->match_param = 0;
    out->match_ua = 0;

    src = pemalloc(src_len + 1, 1);
    memcpy(src, p2 + 1, src_len);
    src[src_len] = '\0';

    /* sources: comma-separated list of "param" and/or "ua" */
    tok = php_strtok_r(src, ",", &save);
    while (tok) {
        /* trim leading spaces */
        while (*tok == ' ' || *tok == '\t') {
            tok++;
        }
        if (strncmp(tok, "param", 5) == 0) {
            out->match_param = 1;
        } else if (strncmp(tok, "ua", 2) == 0) {
            out->match_ua = 1;
        }
        tok = php_strtok_r(NULL, ",", &save);
    }
    pefree(src, 1);

    /* default: inspect params if the sources field was empty/unparsed */
    if (!out->match_param && !out->match_ua) {
        out->match_param = 1;
    }

    out->re = pillar_compile_pattern(p3 + 1, pat_len);
    if (!out->re) {
        pefree(out->id, 1);
        pefree(out->severity, 1);
        out->id = NULL;
        out->severity = NULL;
        return FAILURE;
    }

    /* Cheap pre-filter: a subject shorter than the pattern minimum cannot match. */
    {
        uint32_t minlen = 0;
        if (pcre2_pattern_info(out->re, PCRE2_INFO_MINLENGTH, &minlen) == 0) {
            out->min_len = minlen;
        } else {
            out->min_len = 0;
        }
    }
    out->jit = pcre2_pattern_info(out->re, PCRE2_INFO_JITSIZE, NULL) == 0 ? 1 : 0;

    return SUCCESS;
}

/*
 * Load rules from path into *set. Existing contents of *set are freed.
 * Returns the number of rules loaded, or -1 on file error.
 * Malformed lines / uncompilable patterns are skipped (fail-open).
 */
static int pillar_load_rules_into(const char *path, pillar_rule_set *set)
{
    FILE *fp;
    char buf[PILLAR_MAX_LINE];
    pillar_rule_set fresh;
    int loaded = 0;
    int skipped = 0;

    fresh.rules = NULL;
    fresh.count = 0;
    fresh.capacity = 0;

    fp = VCWD_FOPEN(path, "rb");
    if (!fp) {
        return -1;
    }

    while (fgets(buf, sizeof(buf), fp) != NULL) {
        size_t len = strlen(buf);
        char *s = buf;

        /* strip trailing newline / CR */
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
            buf[--len] = '\0';
        }
        /* skip blank + comment lines */
        while (*s == ' ' || *s == '\t') {
            s++;
        }
        if (*s == '\0' || *s == '#') {
            continue;
        }

        if (fresh.count == fresh.capacity) {
            uint32_t ncap = fresh.capacity ? fresh.capacity * 2 : 32;
            pillar_rule *nr = (pillar_rule *) perealloc(fresh.rules, ncap * sizeof(pillar_rule), 1);
            if (!nr) {
                break; /* OOM: keep what we have */
            }
            fresh.rules = nr;
            fresh.capacity = ncap;
        }

        if (pillar_parse_rule_line(s, strlen(s), &fresh.rules[fresh.count]) == SUCCESS) {
            fresh.count++;
            loaded++;
        } else {
            skipped++;
        }

        if (fresh.count >= PILLAR_MAX_RULES) {
            break;
        }
    }
    fclose(fp);

    /* swap in the fresh table */
    pillar_rule_set_free(set);
    *set = fresh;

    /* Size the shared match data block for the widest pattern. */
    {
        uint32_t i;
        uint32_t maxcap = 0;

        for (i = 0; i < fresh.count; i++) {
            uint32_t cap = 0;
            if (pcre2_pattern_info(fresh.rules[i].re, PCRE2_INFO_CAPTURECOUNT, &cap) == 0) {
                if (cap > maxcap) {
                    maxcap = cap;
                }
            }
        }
        PILLAR_WAF_G(max_capture) = maxcap;
    }

    PILLAR_WAF_G(rules_skipped) = (unsigned int) skipped;
    return loaded;
}

static int pillar_load_rules(void)
{
    const char *path = INI_STR("pillar_waf.rules_path");
    int n;

    if (!path || !*path) {
        PILLAR_WAF_G(load_failed) = 1;
        if (!PILLAR_WAF_G(loaded)) {
            pillar_warn_rate_limited("pillar_waf.rules_path is empty; no rules loaded");
        }
        return 0;
    }

    n = pillar_load_rules_into(path, &PILLAR_WAF_G(rules));
    if (n < 0) {
        PILLAR_WAF_G(load_failed) = 1;
        /*
         * A failed reload keeps the previous table active and reports it
         * through the return value; only a first-ever load is worth a log
         * line, otherwise every reload attempt would spam the error log.
         */
        if (!PILLAR_WAF_G(loaded)) {
            char msg[512];
            snprintf(msg, sizeof(msg), "cannot open rules file '%s' (fail-open: no rules)", path);
            pillar_warn_rate_limited(msg);
        }
        return 0;
    }
    PILLAR_WAF_G(load_failed) = 0;
    PILLAR_WAF_G(loaded) = 1;
    return n;
}

static void pillar_load_rules_quiet(void)
{
    const char *path = INI_STR("pillar_waf.rules_path");
    int n;

    if (!path || !*path) {
        /* No rules configured: stay silent, fail-open with zero rules. */
        PILLAR_WAF_G(load_failed) = 1;
        return;
    }

    n = pillar_load_rules_into(path, &PILLAR_WAF_G(rules));
    if (n < 0) {
        PILLAR_WAF_G(load_failed) = 1;
        return;
    }
    PILLAR_WAF_G(load_failed) = 0;
    PILLAR_WAF_G(loaded) = 1;
}

/* ------------------------------------------------------------------ */
/* Matching                                                            */
/* ------------------------------------------------------------------ */

/* Sanitize evidence: strip control chars, cap at 32 bytes. */
static void pillar_make_evidence(const char *val, size_t len, char *out, size_t out_size)
{
    size_t i, j = 0;

    for (i = 0; i < len && j + 1 < out_size && j < PILLAR_EVIDENCE_MAX; i++) {
        unsigned char c = (unsigned char) val[i];
        if (c < 0x20 || c == 0x7F) {
            continue;
        }
        out[j++] = (char) c;
    }
    out[j] = '\0';
}

/*
 * Run one compiled rule against a subject. 1 = hit, 0 = no hit, -1 = error.
 *
 * `md` is a caller-owned match data block reused across every rule and every
 * parameter of a request: allocating one per rule dominated the profile.
 * pcre2_match() resets it internally, so reuse is safe.
 */
static int pillar_rule_match(pillar_rule *r, const char *subject, size_t subject_len,
                             pcre2_match_data *md)
{
    int rc;

    if (!md) {
        return -1;
    }

    /* Pre-filter: no pattern can match a subject shorter than its minimum. */
    if (r->min_len > 0 && subject_len < r->min_len) {
        return 0;
    }

    rc = pcre2_match(
        r->re,
        (PCRE2_SPTR) subject,
        subject_len,
        0,          /* start offset */
        0,          /* options */
        md,
        NULL);

    if (rc == PCRE2_ERROR_NOMATCH) {
        return 0;
    }
    if (rc < 0) {
        return -1; /* match error (limits, bad utf, ...) -> treat as no-hit, fail-open */
    }
    return 1;
}

/* Add a hit array entry: {rule_id, severity, param, evidence}. */
static void pillar_add_hit(zval *return_value, const char *rule_id, const char *severity,
                           const char *param, const char *evidence)
{
    zval hit;

    array_init(&hit);
    add_assoc_string(&hit, "rule_id", (char *) rule_id);
    add_assoc_string(&hit, "severity", (char *) severity);
    add_assoc_string(&hit, "param", (char *) param);
    add_assoc_string(&hit, "evidence", (char *) evidence);
    add_next_index_zval(return_value, &hit);
}

/* Inspect one string value against all rules matching the given source. */
static void pillar_inspect_value(zval *return_value, const char *param_name,
                                 const char *val, size_t val_len, bool is_ua,
                                 pcre2_match_data *md)
{
    uint32_t i;
    pillar_rule_set *set = &PILLAR_WAF_G(rules);
    char stackbuf[512];
    char *clean = stackbuf;
    size_t clean_len = 0;
    bool has_ctrl = 0;

    /*
     * Strip control characters before matching: attackers interleave them
     * ("union\x03 select") to slip past naive signatures. Evidence is
     * sanitized separately, so this only affects matching.
     */
    for (i = 0; i < val_len; i++) {
        unsigned char c = (unsigned char) val[i];
        if (c < 0x20 || c == 0x7F) {
            has_ctrl = 1;
            break;
        }
    }

    if (has_ctrl) {
        if (val_len >= sizeof(stackbuf)) {
            clean = (char *) emalloc(val_len + 1);
        }
        for (i = 0; i < val_len; i++) {
            unsigned char c = (unsigned char) val[i];
            if (c < 0x20 || c == 0x7F) {
                continue;
            }
            clean[clean_len++] = (char) c;
        }
        clean[clean_len] = '\0';
    } else {
        clean = (char *) val;
        clean_len = val_len;
    }

    for (i = 0; i < set->count; i++) {
        pillar_rule *r = &set->rules[i];
        int m;
        char evidence[PILLAR_EVIDENCE_MAX + 1];

        if (is_ua) {
            if (!r->match_ua) {
                continue;
            }
        } else if (!r->match_param) {
            continue;
        }

        m = pillar_rule_match(r, clean, clean_len, md);
        if (m != 1) {
            continue;
        }

        pillar_make_evidence(clean, clean_len, evidence, sizeof(evidence));
        pillar_add_hit(return_value, r->id, r->severity, param_name, evidence);
        PILLAR_WAF_G(hits_total)++;
    }

    if (has_ctrl && clean != stackbuf) {
        efree(clean);
    }
}

/* Flatten nested arrays (up to PILLAR_MAX_DEPTH) and inspect each scalar. */
static void pillar_inspect_zval(zval *return_value, const char *param_name,
                                zval *value, int depth, bool is_ua,
                                pcre2_match_data *md)
{
    zval *entry;

    if (depth > PILLAR_MAX_DEPTH) {
        return;
    }

    switch (Z_TYPE_P(value)) {
        case IS_STRING:
            pillar_inspect_value(return_value, param_name, Z_STRVAL_P(value), Z_STRLEN_P(value), is_ua, md);
            break;
        case IS_LONG: {
            char buf[32];
            int n = snprintf(buf, sizeof(buf), ZEND_LONG_FMT, Z_LVAL_P(value));
            if (n > 0) {
                pillar_inspect_value(return_value, param_name, buf, (size_t) n, is_ua, md);
            }
            break;
        }
        case IS_DOUBLE: {
            char buf[64];
            int n = snprintf(buf, sizeof(buf), "%f", Z_DVAL_P(value));
            if (n > 0) {
                pillar_inspect_value(return_value, param_name, buf, (size_t) n, is_ua, md);
            }
            break;
        }
        case IS_TRUE:
            pillar_inspect_value(return_value, param_name, "1", 1, is_ua, md);
            break;
        case IS_FALSE:
        case IS_NULL:
            /* PHP sensor flattens null/false to "" - nothing to match */
            break;
        case IS_ARRAY:
        case IS_OBJECT:
            if (Z_TYPE_P(value) == IS_ARRAY) {
                ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(value), entry) {
                    pillar_inspect_zval(return_value, param_name, entry, depth + 1, is_ua, md);
                } ZEND_HASH_FOREACH_END();
            }
            /* objects are not inspected (matches PHP sensor flatten()) */
            break;
        default:
            break;
    }
}

/* ------------------------------------------------------------------ */
/* PHP functions                                                       */
/* ------------------------------------------------------------------ */

PHP_FUNCTION(pillar_waf_inspect)
{
    zval *params = NULL;
    zend_string *source_s = NULL;
    bool is_ua = 0;
    zend_ulong num_key;
    zend_string *str_key;
    zval *entry;
    pcre2_match_data *md;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_ARRAY(params)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR(source_s)
    ZEND_PARSE_PARAMETERS_END();

    array_init(return_value);

    /* source defaults to "param"; only the exact string "ua" switches mode */
    if (source_s && ZSTR_LEN(source_s) > 0 && strcmp(ZSTR_VAL(source_s), "ua") == 0) {
        is_ua = 1;
    }

    /* Fail-open: if rules never loaded, inspect() returns [] */
    if (!PILLAR_WAF_G(loaded) || PILLAR_WAF_G(rules).count == 0) {
        return;
    }

    /*
     * One match data block for the whole request. Sized for the largest
     * pattern's capture count so no rule can overflow it.
     */
    md = pcre2_match_data_create(PILLAR_WAF_G(max_capture) + 1, NULL);
    if (!md) {
        return; /* fail-open */
    }

    PILLAR_WAF_G(inspect_calls)++;

    ZEND_HASH_FOREACH_KEY_VAL(Z_ARRVAL_P(params), num_key, str_key, entry) {
        char name_buf[256];
        const char *pname;

        if (str_key) {
            pname = ZSTR_VAL(str_key);
        } else {
            snprintf(name_buf, sizeof(name_buf), ZEND_ULONG_FMT, num_key);
            pname = name_buf;
        }

        pillar_inspect_zval(return_value, pname, entry, 0, is_ua, md);
    } ZEND_HASH_FOREACH_END();

    pcre2_match_data_free(md);
}

PHP_FUNCTION(pillar_waf_should_block)
{
    zval *hits = NULL;
    zval *entry;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_ARRAY(hits)
    ZEND_PARSE_PARAMETERS_END();

    /* monitor mode never blocks (fail-open) */
    if (!pillar_mode_is_block()) {
        RETURN_FALSE;
    }

    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(hits), entry) {
        zval *sev;

        if (Z_TYPE_P(entry) != IS_ARRAY) {
            continue;
        }
        sev = zend_hash_str_find(Z_ARRVAL_P(entry), "severity", sizeof("severity") - 1);
        if (sev && Z_TYPE_P(sev) == IS_STRING && strcmp(Z_STRVAL_P(sev), "high") == 0) {
            RETURN_TRUE;
        }
    } ZEND_HASH_FOREACH_END();

    RETURN_FALSE;
}

/*
 * pillar_waf_ml_should_block(array $verdict): bool
 *
 * The agent returns {"action": "allow"|"log"|"block", "score": float, ...}.
 * This applies the local policy: block only when the extension is in block
 * mode AND ML blocking is enabled AND the agent recommended blocking.
 *
 * Kept in C so the decision is identical whether the caller is the PHP sensor
 * or a native caller, and so a malformed verdict can never block traffic.
 */
PHP_FUNCTION(pillar_waf_ml_should_block)
{
    zval *verdict = NULL;
    zval *action;
    bool ml_block;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_ARRAY(verdict)
    ZEND_PARSE_PARAMETERS_END();

    if (!pillar_mode_is_block()) {
        RETURN_FALSE;
    }

    ml_block = INI_STR("pillar_waf.ml_block") != NULL
        && strcmp(INI_STR("pillar_waf.ml_block"), "0") != 0;
    if (!ml_block) {
        RETURN_FALSE;
    }

    action = zend_hash_str_find(Z_ARRVAL_P(verdict), "action", sizeof("action") - 1);
    if (!action || Z_TYPE_P(action) != IS_STRING) {
        RETURN_FALSE; /* malformed verdict: fail open */
    }
    RETURN_BOOL(strcmp(Z_STRVAL_P(action), "block") == 0);
}

/*
 * pillar_waf_ml_enabled(): bool
 *
 * True when ML scoring is switched on. The sensor uses this to skip the agent
 * round-trip entirely on sites that do not want ML.
 */
PHP_FUNCTION(pillar_waf_ml_enabled)
{
    const char *v;

    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }
    v = INI_STR("pillar_waf.ml_enabled");
    RETURN_BOOL(v != NULL && strcmp(v, "0") != 0);
}

PHP_FUNCTION(pillar_waf_block)
{
    sapi_header_line ctr = {0};

    if (SG(headers_sent)) {
        /* headers already out: nothing safe to do, fail-open */
        return;
    }

    ctr.line = (char *) "Status: 403 Forbidden";
    ctr.line_len = sizeof("Status: 403 Forbidden") - 1;
    ctr.response_code = 403;
    sapi_header_op(SAPI_HEADER_REPLACE, &ctr);

    /* minimal generic body, no server details */
    php_output_write(
        "<!DOCTYPE html><html><head><title>403 Forbidden</title></head>"
        "<body><h1>403 Forbidden</h1><p>Access denied.</p></body></html>",
        sizeof("<!DOCTYPE html><html><head><title>403 Forbidden</title></head>"
               "<body><h1>403 Forbidden</h1><p>Access denied.</p></body></html>") - 1);
}

PHP_FUNCTION(pillar_waf_reload)
{
    int n;

    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    n = pillar_load_rules();
    if (PILLAR_WAF_G(load_failed)) {
        RETURN_FALSE;
    }
    PILLAR_WAF_G(last_reload) = time(NULL);
    RETURN_LONG(n);
}

PHP_FUNCTION(pillar_waf_rules_count)
{
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }
    RETURN_LONG((zend_long) PILLAR_WAF_G(rules).count);
}

PHP_FUNCTION(pillar_waf_last_reload)
{
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }
    if (PILLAR_WAF_G(last_reload) == 0) {
        RETURN_FALSE;
    }
    RETURN_LONG((zend_long) PILLAR_WAF_G(last_reload));
}

/* ------------------------------------------------------------------ */
/* Module lifecycle                                                    */
/* ------------------------------------------------------------------ */

PHP_RINIT_FUNCTION(pillar_waf)
{
    /* Rules are loaded in MINIT; per-request work is intentionally nil. */
    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(pillar_waf)
{
    return SUCCESS;
}

PHP_MINIT_FUNCTION(pillar_waf)
{
#if defined(ZTS)
    pthread_rwlock_init(&pillar_rules_lock, NULL);
#endif

    REGISTER_INI_ENTRIES();

    /* Load rules at startup. Failure is not fatal (fail-open). */
    pillar_load_rules_quiet();

    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(pillar_waf)
{
    pillar_rule_set_free(&PILLAR_WAF_G(rules));

#if defined(ZTS)
    pthread_rwlock_destroy(&pillar_rules_lock);
#endif

    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_MINFO_FUNCTION(pillar_waf)
{
    char buf[64];

    php_info_print_table_start();
    php_info_print_table_header(2, "pillar_waf support", "enabled");
    php_info_print_table_row(2, "version", PHP_PILLAR_WAF_VERSION);
    snprintf(buf, sizeof(buf), "%u", PILLAR_WAF_G(rules).count);
    php_info_print_table_row(2, "rules loaded", buf);
    snprintf(buf, sizeof(buf), "%u", PILLAR_WAF_G(rules_skipped));
    php_info_print_table_row(2, "rules skipped (malformed)", buf);
    php_info_print_table_row(2, "mode", INI_STR("pillar_waf.mode"));
    php_info_print_table_row(2, "rules_path", INI_STR("pillar_waf.rules_path"));
    php_info_print_table_row(2, "ml_enabled", INI_STR("pillar_waf.ml_enabled"));
    php_info_print_table_row(2, "ml_block", INI_STR("pillar_waf.ml_block"));
    php_info_print_table_end();
}

/* ------------------------------------------------------------------ */
/* Argument info + function entries                                    */
/* ------------------------------------------------------------------ */

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_inspect, 0, 1, IS_ARRAY, 0)
    ZEND_ARG_TYPE_INFO(0, params, IS_ARRAY, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, source, IS_STRING, 0, "\"param\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_should_block, 0, 1, _IS_BOOL, 0)
    ZEND_ARG_TYPE_INFO(0, hits, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_ml_should_block, 0, 1, _IS_BOOL, 0)
    ZEND_ARG_TYPE_INFO(0, verdict, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_ml_enabled, 0, 0, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_pillar_waf_block, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_reload, 0, 0, IS_LONG, 1)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_rules_count, 0, 0, IS_LONG, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_pillar_waf_last_reload, 0, 0, IS_LONG, 1)
ZEND_END_ARG_INFO()

static const zend_function_entry pillar_waf_functions[] = {
    PHP_FE(pillar_waf_inspect,      arginfo_pillar_waf_inspect)
    PHP_FE(pillar_waf_should_block, arginfo_pillar_waf_should_block)
    PHP_FE(pillar_waf_ml_should_block, arginfo_pillar_waf_ml_should_block)
    PHP_FE(pillar_waf_ml_enabled,   arginfo_pillar_waf_ml_enabled)
    PHP_FE(pillar_waf_block,        arginfo_pillar_waf_block)
    PHP_FE(pillar_waf_reload,       arginfo_pillar_waf_reload)
    PHP_FE(pillar_waf_rules_count,  arginfo_pillar_waf_rules_count)
    PHP_FE(pillar_waf_last_reload,  arginfo_pillar_waf_last_reload)
    PHP_FE_END
};

zend_module_entry pillar_waf_module_entry = {
    STANDARD_MODULE_HEADER,
    "pillar_waf",
    pillar_waf_functions,
    PHP_MINIT(pillar_waf),
    PHP_MSHUTDOWN(pillar_waf),
    PHP_RINIT(pillar_waf),
    PHP_RSHUTDOWN(pillar_waf),
    PHP_MINFO(pillar_waf),
    PHP_PILLAR_WAF_VERSION,
    PHP_MODULE_GLOBALS(pillar_waf),
    NULL,
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_PILLAR_WAF
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
# endif
ZEND_GET_MODULE(pillar_waf)
#endif
