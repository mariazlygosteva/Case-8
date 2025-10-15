# Case-study #8
# Developers: Sedelnikova P., Simonov A., Fedotova M.
#
import re
import base64
import codecs


def luhn(card_number: str) -> bool:
    """
    Check card number using Luhn algorithm.
    """
    total = 0
    reverse_digits = card_number[::-1]
    for i, digit in enumerate(reverse_digits):
        n = int(digit)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def find_and_validate_credit_cards(text: str) -> dict:
    """
    Find card numbers and validate them using Luhn algorithm.
    Returns: {'valid': [], 'invalid': []}
    """
    result = {'valid': [], 'invalid': []}
    cards_pattern = r'\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b'
    cards_found = re.findall(cards_pattern, text)

    for card in cards_found:
        clean_number = re.sub(r'[^\d]', '', card)

        if len(clean_number) != 16:
            continue

        if luhn(clean_number):
            result['valid'].append(clean_number)
        else:
            result['invalid'].append(clean_number)

    result['valid'] = list(set(result['valid']))
    result['invalid'] = list(set(result['invalid']))

    return result


def find_secrets(text: str) -> dict:
    """
    Find API keys, passwords, access tokens.
    Returns: list of found secrets
    """
    result = {'api_keys': [], 'passwords': [], 'tokens': []}

    api_key_pattern = r'\b[sp]k_(?:live|test)_[a-zA-Z0-9]{10,40}\b'
    password_pattern = (
        r'(?=\S*[a-z])(?=\S*[A-Z])(?=\S*\d)(?=\S*[\W_])\S{8,30}'
    )
    token_pattern = (
        r'\b(?:eyJ\w{10,}\.\w{10,}\.\w{10,}|[a-fA-F\d]{32,64})\b'
    )

    api_keys = re.findall(api_key_pattern, text)
    passwords = re.findall(password_pattern, text)
    tokens = re.findall(token_pattern, text)

    result['api_keys'] = list(set(api_keys))
    result['passwords'] = list(set(passwords))
    result['tokens'] = list(set(tokens))

    return result


def find_system_info(text: str) -> dict:
    """
    Find system information: IP addresses, files, emails.
    """
    result = {'ips': [], 'files': [], 'emails': []}

    ip_pattern = (
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\."
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\."
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\."
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    )
    file_pattern = (
        r'\b\w+\.txt|pdf|doc|docx|xls|xlsx|jpg|jpeg|'
        r'png|gif|zip|rar|exe|py|java|cpp|html|css|js\b'
    )
    email_pattern = r'\b\w+@\w+\.\w+\b'

    ips_separately = re.findall(ip_pattern, text)
    ips = ['.'.join(octets) for octets in ips_separately]
    files = re.findall(file_pattern, text)
    emails = re.findall(email_pattern, text)

    result['ips'] = list(set(ips))
    result['files'] = list(set(files))
    result['emails'] = list(set(emails))

    return result


def analyze_logs(log_text: str) -> dict:
    """
    Analyze web server logs for security threats.
    """
    sql_injections = []
    xss_attempts = []
    suspicious_user_agents = []
    failed_logins = []

    for line in log_text.splitlines():
        sql_pattern1 = (
            r"(?i)\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION|AND|OR)"
            r".*(?:FROM|WHERE|SET|TABLE)\s*"
        )
        sql_pattern2 = r"(?i).*\s*'.*\s*(?:OR|AND)\s*'.*"

        if re.search(sql_pattern1, line) or re.search(sql_pattern2, line):
            sql_injections.append(line)

        xss_pattern1 = r"(?i)<script.*?>.*?</script>"
        xss_pattern2 = r"(?i)<img.*?src=[\'\"]?javascript:.*?>"
        xss_pattern3 = r"(?i)onerror=[\'\"]?.*?[\'\"]?"

        if (
            re.search(xss_pattern1, line) or
            re.search(xss_pattern2, line) or
            re.search(xss_pattern3, line)
        ):
            xss_attempts.append(line)

        ua_pattern1 = r"(?i)(EvilBot|BadBot)"
        ua_pattern2 = r'(?i)python-requests'

        if re.search(ua_pattern1, line) or re.search(ua_pattern2, line):
            suspicious_user_agents.append(line)


        if " 401 " in line or " 403 " in line:
            failed_logins.append(line)

    return {
        'sql_injections': sql_injections,
        'xss_attempts': xss_attempts,
        'suspicious_user_agents': suspicious_user_agents,
        'failed_logins': failed_logins
    }


def decode_messages(text: str) -> dict:
    """
    Find and decode encoded messages.
    Returns: {'base64': [], 'hex': [], 'rot13': []}
    """
    result = {'base64': [], 'hex': [], 'rot13': []}

    base64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
    base64_matches = re.findall(base64_pattern, text)

    for match in base64_matches:
        try:
            decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
            if decoded.isprintable():
                result['base64'].append({
                    'original': match, 'decoded': decoded
                })
        except Exception:
            pass

    hex_pattern = r'(?:[0-9A-Fa-f]{2}){5,}'
    hex_matches = re.findall(hex_pattern, text)

    for match in hex_matches:
        try:
            decoded = bytes.fromhex(match).decode('utf-8', errors='ignore')
            if decoded.isprintable():
                result['hex'].append({
                    'original': match, 'decoded': decoded
                })
        except Exception:
            pass

    rot13_pattern = (
        r'(?i)(?:rot13|decode)[:\s]*["\']?'
        r'([A-Za-z\s!@#$%^&*()_+\-=\[\]{}|;:,.<>?/]{3,100})["\']?'
    )
    rot13_matches = re.findall(rot13_pattern, text)

    for match in rot13_matches:
        clean_match = match.strip()
        try:
            decoded = codecs.decode(clean_match, 'rot_13')
            result['rot13'].append({
                'original': clean_match, 'decoded': decoded
            })
        except Exception:
            pass

    return result


def normalize_and_validate(text: str) -> dict:
    """
    Convert data to unified format and validate it.
    """
    result = {
        'phones': {'valid': [], 'invalid': []},
        'dates': {'normalized': [], 'invalid': []},
        'inn': {'valid': [], 'invalid': []},
        'cards': {'valid': [], 'invalid': []}
    }

    phones = re.findall(
        r'\+?[78]\s?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}',
        text
    )
    for phone in phones:
        clean_phone = re.sub(r'[^\d+]', '', phone)
        if len(clean_phone) >= 10:
            result['phones']['valid'].append(clean_phone)
        else:
            result['phones']['invalid'].append(phone)

    dates = re.findall(r'\b\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}\b', text)
    for date in dates:
        normal_date = re.sub(r'[/.-]', '.', date)
        result['dates']['normalized'].append(normal_date)

    inns = re.findall(r'\b\d{10,12}\b', text)
    for inn in inns:
        if len(inn) in [10, 12]:
            result['inn']['valid'].append(inn)
        else:
            result['inn']['invalid'].append(inn)

    cards = re.findall(r'\b(?:\d{4}[- ]?){3}\d{4}\b', text)
    for card in cards:
        clean_card = re.sub(r'[^\d]', '', card)
        if len(clean_card) == 16:
            result['cards']['valid'].append(clean_card)
        else:
            result['cards']['invalid'].append(card)

    return result


def generate_comprehensive_report(
    main_text: str,
    log_text: str,
    messy_data: str
) -> dict:
    """
    Generate comprehensive investigation report.
    """
    report = {
        'financial_data': find_and_validate_credit_cards(main_text),
        'secrets': find_secrets(main_text),
        'system_info': find_system_info(main_text),
        'encoded_messages': decode_messages(main_text),
        'security_threats': analyze_logs(log_text),
        'normalized_data': normalize_and_validate(messy_data)
    }
    return report


def print_report(report: dict) -> None:
    """Print report in a nice format."""
    print("=" * 50)
    print("OPERATION 'DATA SHIELD' REPORT")
    print("=" * 50)
    print("\nSECRET KEYS:")
    print("-" * 30)
    secrets = report['secrets']
    print(f"API keys ({len(secrets['api_keys'])}):")
    for key in secrets['api_keys']:
        print(f"  {key}")

    print(f"Passwords ({len(secrets['passwords'])}):")
    for pwd in secrets['passwords']:
        print(f"  {pwd}")

    print(f"Tokens ({len(secrets['tokens'])}):")
    for token in secrets['tokens']:
        print(f"  {token}")

    print("\nSYSTEM INFORMATION:")
    print("-" * 30)
    sys_info = report['system_info']
    print(f"IP addresses ({len(sys_info['ips'])}):")
    for ip in sys_info['ips']:
        print(f"  {ip}")

    print(f"Files ({len(sys_info['files'])}):")
    for file in sys_info['files']:
        print(f"  {file}")

    print(f"Email addresses ({len(sys_info['emails'])}):")
    for email in sys_info['emails']:
        print(f"  {email}")

    print("\nDECODED MESSAGES:")
    print("-" * 30)
    messages = report['encoded_messages']

    print(f"Base64 messages ({len(messages['base64'])}):")
    for msg in messages['base64']:
        print(f"  {msg['original']} -> {msg['decoded']}")

    print(f"Hex messages ({len(messages['hex'])}):")
    for msg in messages['hex']:
        print(f"  {msg['original']} -> {msg['decoded']}")

    print(f"ROT13 messages ({len(messages['rot13'])}):")
    for msg in messages['rot13']:
        print(f"  {msg['original']} -> {msg['decoded']}")

    print("\nSECURITY THREATS:")
    print("-" * 30)
    threats = report['security_threats']
    print(f"SQL injections ({len(threats['sql_injections'])}):")
    for injection in threats['sql_injections']:
        print(f"  {injection}")

    print(f"XSS attacks ({len(threats['xss_attempts'])}):")
    for xss in threats['xss_attempts']:
        print(f"  {xss}")

    print(f"Suspicious User-Agent ({len(threats['suspicious_user_agents'])}):")
    for ua in threats['suspicious_user_agents']:
        print(f"  {ua}")

    print(f"Failed login attempts ({len(threats['failed_logins'])}):")
    for login in threats['failed_logins']:
        print(f"  {login}")

    print("\nNORMALIZED DATA:")
    print("-" * 30)
    norm_data = report['normalized_data']

    print("Phones:")
    print(f"  Valid ({len(norm_data['phones']['valid'])}):")
    for phone in norm_data['phones']['valid']:
        print(f"    {phone}")
    print(f"  Invalid ({len(norm_data['phones']['invalid'])}):")
    for phone in norm_data['phones']['invalid']:
        print(f"    {phone}")

    print(f"Normalized dates ({len(norm_data['dates']['normalized'])}):")
    for date in norm_data['dates']['normalized']:
        print(f"  {date}")

    print("INN:")
    print(f"  Valid ({len(norm_data['inn']['valid'])}):")
    for inn in norm_data['inn']['valid']:
        print(f"    {inn}")
    print(f"  Invalid ({len(norm_data['inn']['invalid'])}):")
    for inn in norm_data['inn']['invalid']:
        print(f"    {inn}")

    print("Cards:")
    print(f"  Valid ({len(norm_data['cards']['valid'])}):")
    for card in norm_data['cards']['valid']:
        print(f"    {card}")
    print(f"  Invalid ({len(norm_data['cards']['invalid'])}):")
    for card in norm_data['cards']['invalid']:
        print(f"    {card}")


def main() -> None:
    """Main function to run the analysis."""
    try:
        with open('examination.txt.txt', 'r', encoding='utf-8') as f:
            main_text = f.read()
            log_text = f.read()
            messy_data = f.read()

        report = generate_comprehensive_report(main_text, log_text, messy_data)
        print_report(report)

    except FileNotFoundError as e:
        print(f"Error: File not found - {e}")
    except Exception as e:
        print(f"An error occurred: {e}")


if __name__ == "__main__":
    main()
