"""Machine-learning detection for the Pillar WAF.

Two models, mirroring open-appsec's design:

* :mod:`pillar.waf.ml.supervised` — trained offline on labelled traffic and
  shipped as a small JSON weight file (the "Basic Model" equivalent).
* :mod:`pillar.waf.ml.baseline` — built in real time from each site's own
  traffic (the "Unsupervised Model" equivalent).

:mod:`pillar.waf.ml.detector` combines both with the deterministic rule engine.

Everything is pure Python: no numpy, no scikit-learn, no compiled extensions.
"""

from __future__ import annotations

from pillar.waf.ml.features import FEATURE_KEYS, HASH_DIM, extract, vectorize

__all__ = ["FEATURE_KEYS", "HASH_DIM", "extract", "vectorize"]
