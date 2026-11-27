dnl config.m4 for the pillar_waf extension

PHP_ARG_ENABLE([pillar_waf],
  [whether to enable the pillar_waf extension],
  [AS_HELP_STRING([--enable-pillar_waf],
    [Enable pillar_waf in-process WAF/RASP accelerator])],
  [no])

if test "$PHP_PILLAR_WAF" != "no"; then
  dnl System PCRE2 (not PHP's bundled copy): public, stable API.
  dnl pcre2.h requires PCRE2_CODE_UNIT_WIDTH before inclusion.
  AC_CHECK_HEADERS([pcre2.h], [], [AC_MSG_ERROR([cannot find pcre2.h, please install libpcre2-dev])],
    [[#define PCRE2_CODE_UNIT_WIDTH 8
]])

  dnl Symbols are versioned with the code-unit suffix (pcre2_compile_8).
  PHP_CHECK_LIBRARY([pcre2-8], [pcre2_compile_8],
    [PHP_ADD_LIBRARY([pcre2-8], 1, PILLAR_WAF_SHARED_LIBADD)],
    [AC_MSG_ERROR([cannot find libpcre2-8, please install libpcre2-dev])],
    [])

  PHP_SUBST([PILLAR_WAF_SHARED_LIBADD])

  PHP_NEW_EXTENSION([pillar_waf], [pillar_waf.c], [$ext_shared])
fi
