# Nexora ML evaluation

Review date: 2026-12-01

## Bundled model results

These are the values in `backend/ml/model.json`, not a newly run training result. Model version `1.0.0` records source name `pixsafe-training.csv`, 11,285 training rows, and a 2,821-row holdout split over 2,402 registrable domains.

| Metric | Bundled holdout |
| --- | ---: |
| Accuracy | 0.8263 |
| Precision | 0.8718 |
| Recall | 0.7706 |
| F1 | 0.8181 |
| False-positive rate | 11.65% (162 / 1,391) |
| False-negative rate | 22.94% (328 / 1,430) |
| Confusion matrix | TP 1,102 · FP 162 · TN 1,229 · FN 328 |
| ROC-AUC | Not available; holdout probabilities were not saved in model metadata. |
| Per-category metrics | Not available; the bundled metadata has no category labels. |

The rule-only engine's recorded metrics on that same holdout are accuracy 0.4108, precision 0.1947, recall 0.0517, F1 0.0818, with TP 74, FP 306, TN 1,085, and FN 1,356. These old results show why rule-only scores should not be described as an accuracy guarantee.

## Changes and regression checks

The model weights were **not retrained or changed**. The original training CSV is not present in the project, so there is no way to reproduce the stored holdout predictions or safely tune on them. The new regression examples are hand-written checks, not a representative independent dataset.

The combined scanner now shows ML probabilities from 50% up to the danger threshold as `SUSPICIOUS`, and reserves `DANGER` for stronger evidence. The heuristic path also gives explicit caution to punycode and redirect URLs and does not call a shortened URL safe when its destination was not analyzed. The scanner was checked against 12 phishing-style examples and 13 legitimate examples, all passing their expected results. This is a regression set, not a statistically valid accuracy or false-positive measurement.

## Evaluation limits and next retraining steps

- The trainer currently reports one domain-separated 80/20 split. It does not produce a separate validation and test set, tune a threshold on validation data, or save ROC-AUC inputs.
- No newly registered-domain labels are bundled; domain age is not inferred from URL text.
- The raw training CSV and source-feed snapshot are unavailable, so duplicate detection and label quality could not be independently reviewed.
- No before/after ML score is reported because the weights and training data were not changed.
- To make a defensible next model release, retain dated source feeds, normalize and deduplicate URLs, split by registrable domain into train/validation/test groups, select thresholds only on validation data, and publish the untouched test confusion matrix, FPR/FNR, calibration and ROC-AUC where probabilities are available.

`SAFE` and `DANGER` are automated opinions. Threat-intelligence failures remain unavailable and do not turn a locally suspicious result into `SAFE`.
