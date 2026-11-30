"""Conservative triage policy; not a calibrated probability."""

def assess(report):
    codes = {f['code'] for f in report['findings'] if f['severity'] == 'review'}
    strong = {'deceptive_double_extension', 'unusual_link_scheme'}
    identity = {'display_name_domain_mismatch', 'similar_reply_domain'}
    links = {'display_destination_mismatch', 'similar_link_domain', 'url_userinfo'}
    if codes & strong or (codes & identity and codes & links):
        return 'HIGH_CONCERN', 'Strong structural indicator or corroborating identity and link concerns.'
    if codes:
        return 'REVIEW_REQUIRED', 'One or more security indicators warrant inspection.'
    return 'INSUFFICIENT_EVIDENCE', 'No review-level indicator found; authenticity and safety remain unverified.'
