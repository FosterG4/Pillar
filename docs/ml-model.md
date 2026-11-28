# Machine-learning detection

Pillar's WAF uses the same **two-model** design as open-appsec:

| Model | Trained | Scope | Pillar module |
|---|---|---|---|
| **Supervised** | offline, shipped with the product | global | [`pillar/waf/ml/supervised.py`](../pillar/waf/ml/supervised.py) |
| **Unsupervised** | in real time, in the protected environment | per site | [`pillar/waf/ml/baseline.py`](../pillar/waf/ml/baseline.py) |

Both feed [`pillar/waf/ml/detector.py`](../pillar/waf/ml/detector.py), which
combines them with the deterministic rule engine into one verdict.

Everything is **pure Python** — no numpy, no scikit-learn, no compiled
extensions. A cPanel server runs this with the stock interpreter, and every
model file is inspectable JSON rather than an opaque binary blob.

---

## Why two models

A signature rule answers "have I seen this exact attack before?". The models
answer two different questions that rules cannot:

- **Supervised** — "does this look like the attack traffic I was trained on?"
  Generalizes across payload families, so a novel SQLi variant still scores high
  even though no rule matches it.
- **Unsupervised** — "does this look like anything this *site* normally sends?"
  A parameter that has only ever carried a 3-word search query suddenly carrying
  2 KB of base64 is anomalous here, regardless of what it contains.

The supervised model is the "Basic Model" equivalent: it ships with Pillar and
works immediately. Training your own on your traffic is the "Advanced Model"
equivalent — see [Training](#training).

---

## Features

[`pillar/waf/ml/features.py`](../pillar/waf/ml/features.py) produces two
representations of a request value.

### Named features (35)

Used by the unsupervised baseline, because it needs interpretable per-feature
statistics.

| Group | Features |
|---|---|
| Shape | `length`, `entropy`, `distinct_ratio`, `max_token_len` |
| Character classes | `digit_ratio`, `alpha_ratio`, `upper_ratio`, `special_ratio`, `nonascii_ratio` |
| Punctuation (log-scaled) | `quotes`, `angles`, `parens`, `semicolons`, `equals`, `slashes`, `backslashes`, `percents`, `pluses`, `spaces`, `dashes`, `dots`, `braces`, `brackets`, `pipes`, `ampersands` |
| Flags | `has_null`, `has_control`, `has_encoded`, `has_traversal`, `has_sql_kw`, `has_js_kw`, `has_php_kw`, `has_shell_kw`, `has_template`, `has_comment` |

Counts are `log1p`-scaled so one huge payload cannot dominate the baseline.
Ratios are in `[0, 1]`.

### Hashed n-gram vector

Used by the supervised classifier. Character 2-, 3- and 4-grams are hashed into
4096 dimensions with **signed** feature hashing (FNV-1a; the top hash bit picks
the sign), then L2-normalized.

Signed hashing matters: with unsigned hashing, collisions systematically inflate
the dot product and the model drifts toward "everything is malicious". The sign
bit makes collisions cancel in expectation.

Feature hashing also means the vocabulary is unbounded and nothing has to be
persisted — the model file is just weights.

---

## Supervised model

Logistic regression trained with SGD over the hashed vector.

```python
from pillar.waf.ml.supervised import SupervisedModel, load_or_seed

model = load_or_seed(None)          # seed model, no training needed
model.score("1' UNION SELECT password FROM users--")   # -> 0.96
model.score("customer@example.com")                    # -> 0.01
```

Key behaviours:

- **Untrained scores 0.0, not 0.5.** A fresh model has zero weights, so a raw
  sigmoid would return 0.5 and flag every request. A WAF must fail open, so
  `score()` short-circuits to `0.0` when `is_trained` is false.
- **`predict(threshold=None)`** honours the model's own persisted threshold;
  pass a float to override.
- **`load_or_seed()` swallows `ModelFormatError`** and falls back to the seed
  model. A corrupt model file must never take the WAF offline.
  `SupervisedModel.load()` itself still raises, so tooling can detect corruption.
- **Deterministic.** `train(..., seed=0)` twice gives identical scores.
- **Sigmoid exponent clamped to ±60** — no overflow, output strictly in `(0, 1)`.

The seed model is trained on an embedded corpus of 73 benign and 65 malicious
values and reaches 1.00 accuracy / precision / recall on it, with held-out
payloads separating cleanly (benign 0.01–0.15, malicious 0.68–0.99). Saved size
is ~73 KB (2742 non-zero weights).

---

## Unsupervised baseline

Per-site Welford statistics over the named features, plus a bounded exact-value
counter so repeats score exactly zero.

```python
from pillar.waf.ml.baseline import SiteBaseline

baseline = SiteBaseline("shop.example.com", min_samples=50)
for query in benign_queries:
    baseline.observe("q", query)

anomaly = baseline.score("q", "1' UNION SELECT password FROM users--")
# score=0.999 ready=True
# reasons: ['has_sql_kw never seen for this parameter',
#           'dashes 1.1 is 4.4 sigma above baseline',
#           'entropy 4.41 is 4.2 sigma above baseline']
```

### Scoring formula

Per feature, a one-sided z-score with a floored denominator:

$$z_f=\frac{x_f-\mu_f}{\max\left(\sigma_f,\ \max\left(0.25,\ 0.05\cdot\max\left(\left|\mu_f\right|,1\right)\right)\right)}$$

Only positive deviations count, clipped at 50. `has_*` flags never observed as
`1` get a fixed $z=8$ and weight 2.0; observed flags use Bernoulli variance
$p(1-p)$. The top three weighted deviations combine with diminishing returns,
then saturate:

$$\text{score}=1-\exp\left(-\frac{\sum_i w_i z_i \cdot (1,\ 0.5,\ 0.25)_i}{3}\right)$$

plus a `log2(ratio)` bonus when the raw length exceeds twice the baseline max.

Design notes:

- **`MIN_STD_FLOOR = 0.25`** — a zero-variance feature ("this parameter never
  contains a quote") would otherwise turn one benign character into a 20-sigma
  alarm. Features are ratios or `log1p` counts, so 0.25 is the smallest
  meaningful deviation.
- **`ready` requires both** the global `min_samples` *and* ≥5 samples for that
  specific parameter. A parameter seen twice should not be judged.
- **Exact-value cache** is a bounded counter (cap 200) evicting the rarest
  entry, so repeats score exactly 0 without unbounded memory. It can be
  disabled with `PILLAR_ML_BASELINE_EXACT_CACHE=false`.
- **Length bonus** exists because `length` is log-scaled; without it a 10 KB
  value only reaches ~2 sigma.
- **Atomic save** via `.tmp` + `replace`.
- **Site ids are sanitized** — `"evil/../site"` becomes `"evil_site"`, so a
  hostile site name cannot escape the baseline directory.

`BaselineStore` manages many sites, one JSON file each.

---

## Combined detector

```python
from pillar.waf.ml.detector import Detector, DetectorConfig

detector = Detector.from_paths(
    rules_dir=Path("pillar/waf/rules"),
    model_path=Path("/var/lib/pillar/ml/supervised.json"),
    baseline_path=Path("/var/lib/pillar/ml/baselines/shop.example.com.json"),
    config=DetectorConfig(supervised_block=0.90, baseline_block=0.95),
)
result = detector.inspect({"q": "1' UNION SELECT password FROM users--"})
print(result.explain())
# block (score 1.00): rule:T-SQLI=1.00, supervised:request=0.95, baseline:q=1.00
```

Decision order:

1. **A high-severity rule hit blocks**, unconditionally (unless `rules_block=False`).
2. **No signal at all allows** — without this guard a log threshold of `0.0`
   would log every request.
3. **ML block** if either model exceeds its block threshold. With
   `require_agreement=True`, *both* must exceed it.
4. **Log** if either model exceeds its log threshold.
5. Otherwise **allow**.

Defaults are deliberately conservative: ML alone never blocks until an operator
raises the thresholds after reviewing monitor-mode data.

### Fail-open everywhere

| Failure | Behaviour |
|---|---|
| No rules, no models | allow |
| Missing model file | seed model |
| Corrupt model file | seed model + warning |
| Model raises during scoring | that signal is skipped |
| Baseline not ready | baseline ignored |
| Rule engine raises | ML still runs |

---

## CLI

```bash
# Model and baseline status
pillar waf ml status

# Inspect one value through rules + both models
pillar waf inspect --value "1' UNION SELECT password FROM users--"
pillar waf inspect --site shop.example.com --value "search term 42"

# Train a supervised model from a JSONL corpus
pillar waf ml train corpus.jsonl --epochs 50 --output /var/lib/pillar/ml/supervised.json

# Build a per-site baseline from benign traffic
pillar waf ml baseline shop.example.com benign.jsonl --min-samples 50
```

### Corpus formats

Supervised training — one JSON object per line:

```jsonl
{"value": "customer@example.com", "label": 0}
{"value": "1 union select password from users", "label": 1}
```

Baseline — one observed benign parameter per line:

```jsonl
{"param": "q", "value": "blue cotton shirt"}
{"param": "page", "value": "2"}
```

Lines starting with `#` and blank lines are skipped. Malformed lines are
reported and skipped rather than aborting the run.

---

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `PILLAR_ML_ENABLED` | `true` | Master switch for ML scoring |
| `PILLAR_ML_MODEL_PATH` | `<state>/ml/supervised.json` | Supervised model file |
| `PILLAR_ML_BASELINE_DIR` | `<state>/ml/baselines` | Per-site baseline directory |
| `PILLAR_ML_SUPERVISED_BLOCK` | `0.90` | Supervised block threshold |
| `PILLAR_ML_SUPERVISED_LOG` | `0.60` | Supervised log threshold |
| `PILLAR_ML_BASELINE_BLOCK` | `0.95` | Baseline block threshold |
| `PILLAR_ML_BASELINE_LOG` | `0.75` | Baseline log threshold |
| `PILLAR_ML_REQUIRE_AGREEMENT` | `false` | Require both models to agree before an ML-only block |
| `PILLAR_ML_LEARN_ENABLED` | `false` | Learn baselines from live traffic |
| `PILLAR_ML_LEARN_SAMPLE_RATE` | `0.1` | Fraction of allowed requests to learn from |
| `PILLAR_ML_LEARN_FLUSH_SECONDS` | `60` | How often accumulated observations are written |

---

## Learning from live traffic

Assembling a benign corpus by hand is tedious, so the agent can learn from the
requests it already inspects. Enable it with `PILLAR_ML_LEARN_ENABLED=true`.

```python
from pillar.waf.ml.baseline import BaselineStore
from pillar.waf.ml.learner import BaselineLearner

store = BaselineStore("/var/lib/pillar/ml/baselines")
store.load_all()
learner = BaselineLearner(store, sample_rate=0.1, flush_interval=60.0)
learner.start()

learner.maybe_observe("shop.example.com", {"q": "blue shoes"}, allowed=True)
learner.stop()   # flushes anything pending
```

The learner is wired into `POST /waf/inspect`: when a request is **allowed** and
the site id is present, it is sampled and folded into that site's baseline.

Design rules, each of which matters:

- **Never learn from an attack.** Only `action == "allow"` requests are
  observed. A blocked or logged request is exactly the traffic the baseline must
  keep treating as anomalous — learning from it would teach the model that
  attacks are normal.
- **Sampling, not every request.** Observing everything makes the baseline chase
  its own tail and adds disk I/O to the request path. Default 10%.
- **Batched writes.** Observations accumulate in memory and flush on a timer, so
  a busy site does not rewrite its baseline file per request.
- **Bounded.** At most 32 parameters per request, and the flush interval bounds
  what is lost on a crash.
- **Fail-open.** Any error is logged and swallowed; learning never affects a
  request.

`pillar waf ml status` shows the baseline sites. `POST /waf/observe` remains
available for feeding a known-benign request explicitly.

---

## Rollout

1. Deploy with `PILLAR_ML_ENABLED=true` but raise both block thresholds to
   `1.01` (effectively unreachable) so ML only logs.
2. Let the baseline observe real traffic for a few days. `pillar waf ml status`
   shows which sites are `ready`.
3. Review the logged signals. Raise `PILLAR_ML_SUPERVISED_LOG` /
   `PILLAR_ML_BASELINE_LOG` if the log is noisy.
4. Lower the block thresholds to their defaults once the log is clean.
5. Consider `PILLAR_ML_REQUIRE_AGREEMENT=true` for high-traffic sites where a
   false positive is expensive.

---

## Privacy

Only **derived features** are persisted: entropy, character-class ratios,
log-scaled punctuation counts, and keyword flags. Raw parameter values are never
written to the model or baseline files.

The one exception is the baseline's exact-value cache, which keeps at most 200
distinct values per parameter so that repeats score as normal. That cache is
what makes "this exact query was seen 400 times" work. If your policy forbids
storing any raw values, set `PILLAR_ML_BASELINE_EXACT_CACHE=false`: values are
no longer remembered, values already on disk are dropped when a baseline is
loaded, and repeats fall back to statistical scoring.

Model files are plain JSON, so an operator can audit exactly what the WAF
learned.
