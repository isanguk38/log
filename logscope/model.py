"""Multinomial Naive Bayes text classifier, CPU only; JSON serializable artifacts."""
from collections import Counter
import math
import re
from .parser import template

LABELS = ('normal', 'warning', 'critical')
# Small additive smoothing: with Laplace (1.0) a class with few examples wins every word it never
# saw, so routine DEBUG lines with long SQL were labelled critical. Older artifacts keep 1.0.
ALPHA = 0.001

def tokens(event):
    text = template(event.get('message', '')).lower()
    words = re.findall(r'[a-z가-힣_]+|/[a-z_/{}-]+|<\w+>', text)
    words += ['level_' + event.get('level', '').lower(), 'status_' + event.get('status', '')[:1] + 'xx']
    return Counter(words)

def train(rows):
    counts = {label: Counter() for label in LABELS}
    docs = Counter()
    for event, label in rows:
        docs[label] += 1; counts[label].update(tokens(event))
    if any(docs[label] < 2 for label in LABELS):
        raise ValueError('정상·경고·심각 각각 서로 다른 패턴의 확정 정답이 2개 이상 필요합니다.')
    vocab = sorted(set().union(*(set(c) for c in counts.values())))
    return {'algorithm': 'multinomial-naive-bayes-v2', 'alpha': ALPHA, 'docs': dict(docs), 'counts': {k: dict(v) for k, v in counts.items()}, 'vocab': vocab, 'totals': {k: sum(v.values()) for k, v in counts.items()}, 'samples': len(rows)}

def predict(artifact, event):
    features = tokens(event); vocabulary = set(artifact['vocab'])
    known = set(features) & vocabulary
    if not known: return 'unknown', 0, '모델에 알려진 특징 없음'
    scores = {}
    alpha = artifact.get('alpha', 1)
    for label in LABELS:
        scores[label] = math.log(artifact['docs'][label] / artifact['samples'])
        for word in known:
            scores[label] += min(features[word], 3) * math.log((artifact['counts'][label].get(word, 0) + alpha) / (artifact['totals'][label] + alpha * len(vocabulary)))
    best = max(scores, key=scores.get)
    denominator = sum(math.exp(score - scores[best]) for score in scores.values())
    score = 1 / denominator
    coverage = len(known) / max(len(features), 1)
    clues = sorted(known, key=lambda w: artifact['counts'][best].get(w, 0), reverse=True)[:5]
    if score < .65 or coverage < .35:
        return 'unknown', round(score, 4), '불확실한 모델 결과: 검토 필요 / 특징 ' + ', '.join(clues)
    return best, round(score, 4), '모델 특징: ' + ', '.join(clues)

def evaluate(artifact, rows):
    matrix = {actual: {pred: 0 for pred in (*LABELS, 'unknown')} for actual in LABELS}
    for event, actual in rows:
        prediction, _, _ = predict(artifact, event); matrix[actual][prediction] += 1
    metrics = {}
    for label in LABELS:
        tp = matrix[label][label]; actual = sum(matrix[label].values())
        predicted = sum(matrix[c][label] for c in LABELS)
        metrics[label] = {'precision': tp / predicted if predicted else None, 'recall': tp / actual if actual else None, 'support': actual}
    return {'matrix': matrix, 'classes': metrics, 'samples': len(rows), 'warning': '별도 평가용 업로드의 확정 정답으로 평가합니다. 표본과 패턴이 적으면 일반화 성능을 보장하지 않습니다.'}
