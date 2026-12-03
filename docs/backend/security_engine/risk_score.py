"""Explainable, deterministic heuristic scores. Not malware probabilities."""
RULE_WEIGHTS = {
    '/JavaScript': 25, '/JS': 20, '/Launch': 45, '/OpenAction': 25,
    '/EmbeddedFile': 20, '/AA': 20, '/RichMedia': 20, '/XFA': 10, '/SubmitForm': 30,
}
ENGINE_VERSION = '1.1'
THRESHOLDS = {'medium': 30, 'high': 70}


def _check_rules(weights, thresholds):
    if not isinstance(weights, dict) or not all(isinstance(k, str) and type(v) is int and 0 <= v <= 100 for k, v in weights.items()):
        raise ValueError('Invalid rule weights')
    if not isinstance(thresholds, dict) or not all(type(thresholds.get(k)) is int for k in ('medium', 'high')):
        raise ValueError('Invalid thresholds')
    if not 0 < thresholds['medium'] < thresholds['high'] <= 100:
        raise ValueError('Invalid thresholds')


def calculate_risk(indicators, weights=None, thresholds=None):
    """Optional weights/thresholds override the defaults; the result reports the values actually used."""
    weights = RULE_WEIGHTS if weights is None else weights
    thresholds = THRESHOLDS if thresholds is None else thresholds
    _check_rules(weights, thresholds)
    if not isinstance(indicators, list):
        raise ValueError('Indicators must be a list')
    score, reasons, seen = 0, [], set()
    for item in indicators:
        if not isinstance(item, dict):
            raise ValueError('Invalid indicator format')
        name = item.get('indicator')
        if not isinstance(name, str):
            raise ValueError('Invalid indicator name')
        if name in seen:
            continue
        seen.add(name)
        weight = weights.get(name, 0)
        if weight:
            score += weight
            reasons.append({'indicator': name, 'rule_id': 'PDF-' + name.lstrip('/').upper(), 'weight': weight, 'explanation': str(item.get('reason') or name)[:200]})
    score = min(score, 100)
    severity = 'high' if score >= thresholds['high'] else 'medium' if score >= thresholds['medium'] else 'low'
    return {'risk_score': score, 'severity': severity, 'reasons': reasons, 'engine_version': ENGINE_VERSION, 'thresholds': dict(thresholds), 'rule_weights': dict(weights)}
