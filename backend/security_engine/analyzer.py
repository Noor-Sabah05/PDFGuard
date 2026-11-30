"""Static analysis of validated input using one bounded PDF reader."""
from hashlib import sha256
from io import BytesIO

from pypdf import PdfReader, apply_configuration

from backend.security_engine.decompression import PARSER_LIMITS
from backend.security_engine.indicators import inspect_objects
from backend.security_engine.metadata import reader_metadata
from backend.security_engine.risk_score import calculate_risk
from backend.security_engine.validation import read_pdf_bytes


def analyze_pdf(file_path, rules=None):
    return analyze_bytes(read_pdf_bytes(file_path), rules)


@apply_configuration(PARSER_LIMITS)
def analyze_bytes(data, rules=None):
    rules = rules or {}
    try:
        reader = PdfReader(BytesIO(data), strict=True)
        metadata = reader_metadata(reader)
        if not reader.is_encrypted:
            scan = inspect_objects(reader)
    except Exception:
        raise ValueError('PDF structure could not be parsed') from None

    digest = sha256(data).hexdigest()
    if metadata['status'] == 'encrypted':
        return {'status': 'encrypted', 'sha256': digest, 'metadata': metadata, 'indicators': [], 'risk': None, 'explanation': 'Encrypted PDF: content analysis was not completed.', 'recommended_action': 'Manual review; do not treat as safe.'}
    risk = calculate_risk(scan['indicators'], weights=rules.get('weights'), thresholds=rules.get('thresholds'))
    if scan['indicators']:
        explanation = 'Configured suspicious structures detected; review listed evidence.'
    else:
        explanation = 'No configured suspicious indicators detected.'
    if risk['severity'] == 'high':
        recommendation = 'Escalate for manual review.'
    elif risk['severity'] == 'medium':
        recommendation = 'Review before release.'
    elif scan['indicators']:
        recommendation = 'Review the listed findings. The score is below the medium threshold.'
    else:
        recommendation = 'Follow standard precautions when handling this file.'
    return {'status': 'completed', 'sha256': digest, 'metadata': metadata, 'indicators': scan['indicators'], 'objects_inspected': scan['objects_inspected'], 'risk': risk, 'explanation': explanation, 'recommended_action': recommendation}
