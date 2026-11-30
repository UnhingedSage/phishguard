from pathlib import PurePath
from .sender_analysis import finding

RISKY = {'.exe', '.scr', '.bat', '.cmd', '.js', '.vbs', '.ps1', '.msi', '.lnk', '.hta'}
MACRO = {'.docm', '.xlsm', '.pptm'}


def analyze_attachments(email):
    findings = []
    expected = {'.pdf': 'application/pdf', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg'}
    for item in email['attachments']:
        name = item['filename'].rstrip(' .').lower()
        suffix = PurePath(name).suffix
        if suffix in RISKY and PurePath(PurePath(name).stem).suffix in {'.pdf', '.doc', '.docx', '.jpg', '.png', '.txt', '.xlsx'}:
            findings.append(finding('deceptive_double_extension', 'review', 'Document-like extension precedes executable extension.'))
        if suffix in expected and item['mime_type'] not in (expected[suffix], 'application/octet-stream'):
            findings.append(finding('declared_mime_mismatch', 'info', 'Declared MIME type differs from filename extension.'))
        if suffix in RISKY:
            findings.append(finding('executable_attachment', 'review', f'Potentially executable attachment: {item["filename"]}'))
        elif suffix in MACRO:
            findings.append(finding('macro_capable_attachment', 'review', f'Macro-capable file: {item["filename"]}'))
    return {'attachments': email['attachments'], 'findings': findings}
