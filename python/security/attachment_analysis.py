from pathlib import PurePath
from .sender_analysis import finding

RISKY = {'.exe', '.scr', '.bat', '.cmd', '.js', '.vbs', '.ps1', '.msi', '.lnk', '.hta'}
MACRO = {'.docm', '.xlsm', '.pptm'}


def analyze_attachments(email):
    findings = []
    for item in email['attachments']:
        name = item['filename'].rstrip(' .').lower()
        suffix = PurePath(name).suffix
        if suffix in RISKY:
            findings.append(finding('executable_attachment', 'review', f'Potentially executable attachment: {item["filename"]}'))
        elif suffix in MACRO:
            findings.append(finding('macro_capable_attachment', 'review', f'Macro-capable file: {item["filename"]}'))
    return {'attachments': email['attachments'], 'findings': findings}
