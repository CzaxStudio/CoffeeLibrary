// ══════════════════════════════════════════════════════════════════════════
//  coffee  —  OSINT Intelligence Library  v1.0.0
//  site    :  coffee
//  author  :  CzaxStudio
//  license :  MIT
//
//  A full-spectrum OSINT library. Sit down with a coffee and let it work.
//
//  EXPORTS:
//    coffee.personSearch(name)          — Find digital footprint of a person
//    coffee.emailIntel(email)           — Full email address investigation
//    coffee.phoneIntel(number)          — Phone number OSINT
//    coffee.domainProfile(domain)       — Complete domain intelligence
//    coffee.ipProfile(ip)               — Deep IP investigation
//    coffee.orgIntel(orgName)           — Organisation/company OSINT
//    coffee.infraMap(domain)            — Map the infrastructure of a target
//    coffee.pasteMonitor(query)         — Search paste sites for leaked data
//    coffee.subdomainEnum(domain)       — Subdomain enumeration
//    coffee.sslIntel(domain)            — Deep TLS/SSL certificate intelligence
//    coffee.linkedAssets(domain)        — Find all assets linked to a domain
//    coffee.fullReport(target)          — Auto-detect target type and run all
// ══════════════════════════════════════════════════════════════════════════

// ── Internal display helpers ──────────────────────────────────────────────

probe _cf_banner(title) {
    compute("")
    compute("  ╔══════════════════════════════════════════════════════════╗")
    let pad = "  ║  ☕ COFFEE OSINT — " -> upper(title)
    compute(pad)
    compute("  ╚══════════════════════════════════════════════════════════╝")
}

probe _cf_hdr(title) {
    compute("")
    compute("  ┌──────────────────────────────────────────────────────────┐")
    compute("  │  " -> title)
    compute("  └──────────────────────────────────────────────────────────┘")
}

probe _cf_divider() {
    compute("  ──────────────────────────────────────────────────────────")
}

probe _cf_ok(msg)   { compute("    [+] " -> msg) }
probe _cf_warn(msg) { compute("    [!] " -> msg) }
probe _cf_crit(msg) { compute("    [✖] " -> msg) }
probe _cf_info(msg) { compute("    [i] " -> msg) }

probe _cf_field(label, val) {
    let lpad = label
    scan (let i = len(lpad); i < 24; i++) { lpad = lpad -> " " }
    compute("    " -> lpad -> ": " -> str(val))
}

// ── Internal: detect whether a string is an IP, email, domain, or name ────

probe _cf_targetType(target) {
    // IP: all digits and dots, 4 segments
    let t = lower(target)
    if contains(t, "@") { return "email" }

    // Check if it looks like a phone number (starts with + or has mostly digits)
    let digits = 0
    scan (let i = 0; i < len(t); i++) {
        let c = slice(t, i, i+1)
        if c == "0" or c == "1" or c == "2" or c == "3" or c == "4" or
           c == "5" or c == "6" or c == "7" or c == "8" or c == "9" {
            digits = digits + 1
        }
    }
    if digits >= 7 and len(t) <= 15 and (contains(t, "+") or digits == len(t)) {
        return "phone"
    }

    // IP: contains dots, no letters after stripping dots
    if contains(t, ".") {
        let parts = 0
        // simple check: 4 numeric groups
        let hasAlpha = false
        scan (let i = 0; i < len(t); i++) {
            let c = slice(t, i, i+1)
            if c == "a" or c == "b" or c == "c" or c == "d" or c == "e" or
               c == "f" or c == "g" or c == "h" or c == "i" or c == "j" or
               c == "k" or c == "l" or c == "m" or c == "n" or c == "o" or
               c == "p" or c == "q" or c == "r" or c == "s" or c == "t" or
               c == "u" or c == "v" or c == "w" or c == "x" or c == "y" or
               c == "z" { hasAlpha = true }
        }
        if not hasAlpha { return "ip" }
        return "domain"
    }

    return "person"
}

// ── Internal: risk score label ────────────────────────────────────────────

probe _cf_riskLabel(score) {
    if score >= 80 { return "CRITICAL" }
    if score >= 60 { return "HIGH" }
    if score >= 40 { return "MEDIUM" }
    if score >= 20 { return "LOW" }
    return "MINIMAL"
}

// ── Internal: check if a domain looks suspicious ─────────────────────────

probe _cf_suspiciousDomain(domain) {
    let d = lower(domain)
    let flags = []

    // Homoglyph / typosquat indicators
    if contains(d, "paypa1") or contains(d, "g00gle") or contains(d, "micros0ft") or
       contains(d, "arnazon") or contains(d, "faceb00k") or contains(d, "apple-id") {
        flags = append(flags, "Possible brand impersonation")
    }

    // Suspicious TLDs
    if contains(d, ".tk") or contains(d, ".ml") or contains(d, ".ga") or
       contains(d, ".cf") or contains(d, ".gq") or contains(d, ".xyz") or
       contains(d, ".top") or contains(d, ".click") or contains(d, ".link") {
        flags = append(flags, "High-abuse TLD")
    }

    // IP-based URL
    if contains(d, "//1") or contains(d, "//2") or contains(d, "//192.") {
        flags = append(flags, "IP-based URL (no domain)")
    }

    // Excessive dashes / very long subdomain
    if contains(d, "---") or contains(d, "--") {
        flags = append(flags, "Excessive dashes (typosquat indicator)")
    }

    return flags
}

// ══════════════════════════════════════════════════════════════════════════
//  1. personSearch(name)
//  Builds a digital footprint for a full name or username.
//  Checks email format guesses, paste leaks, and name-derived domains.
// ══════════════════════════════════════════════════════════════════════════

probe personSearch(name) {
    _cf_banner("PERSON SEARCH — " -> name)

    let nameLow  = lower(name)
    let nameParts = []
    // Rough split on space
    let part = ""
    scan (let i = 0; i < len(nameLow); i++) {
        let c = slice(nameLow, i, i+1)
        if c == " " {
            if len(part) > 0 { nameParts = append(nameParts, part) }
            part = ""
        } else {
            part = part -> c
        }
    }
    if len(part) > 0 { nameParts = append(nameParts, part) }

    let first = ""
    let last  = ""
    if len(nameParts) >= 1 { first = nameParts[0] }
    if len(nameParts) >= 2 { last  = nameParts[1] }

    // ── Username permutations ─────────────────────────────────────────
    _cf_hdr("USERNAME PERMUTATIONS")
    let usernames = []
    if first != "" and last != "" {
        usernames = append(usernames, first -> last)
        usernames = append(usernames, first -> "." -> last)
        usernames = append(usernames, first -> "_" -> last)
        usernames = append(usernames, slice(first, 0, 1) -> last)
        usernames = append(usernames, first -> slice(last, 0, 1))
        usernames = append(usernames, last -> first)
        usernames = append(usernames, first -> last -> "1")
        usernames = append(usernames, first -> last -> "123")
    } else {
        usernames = append(usernames, nameLow)
        usernames = append(usernames, nameLow -> "_")
        usernames = append(usernames, nameLow -> "1")
        usernames = append(usernames, nameLow -> "123")
        usernames = append(usernames, "real" -> nameLow)
        usernames = append(usernames, "the" -> nameLow)
    }

    _cf_info("Likely usernames to investigate:")
    each u in usernames { _cf_field("  username", u) }

    // ── Social platform search URLs ───────────────────────────────────
    _cf_hdr("PLATFORM SEARCH LINKS")
    let query = nameLow
    if first != "" and last != "" { query = first -> "+" -> last }

    _cf_info("Search these platforms manually:")
    compute("    GitHub      : https://github.com/" -> nameParts[0])
    compute("    Twitter/X   : https://twitter.com/" -> nameParts[0])
    compute("    LinkedIn    : https://linkedin.com/in/" -> nameParts[0])
    compute("    Instagram   : https://instagram.com/" -> nameParts[0])
    compute("    Reddit      : https://reddit.com/user/" -> nameParts[0])
    compute("    HaveIBeenPwned: https://haveibeenpwned.com/")
    compute("    Google Dork : https://www.google.com/search?q=%22" -> query -> "%22")
    compute("    Pipl        : https://pipl.com/search/?q=" -> query)

    // ── Email format guesses ──────────────────────────────────────────
    _cf_hdr("COMMON EMAIL PATTERNS")
    if first != "" and last != "" {
        let emails = [
            first -> "@gmail.com",
            first -> "." -> last -> "@gmail.com",
            first -> last -> "@gmail.com",
            slice(first, 0, 1) -> last -> "@gmail.com",
            first -> "." -> last -> "@outlook.com",
            first -> "." -> last -> "@yahoo.com",
            first -> "@" -> last -> ".com"
        ]
        _cf_info("Common email patterns to verify:")
        each e in emails { _cf_field("  pattern", e) }
    }

    // ── Paste site search ─────────────────────────────────────────────
    _cf_hdr("PASTE LEAK SEARCH")
    let paste = pastefind(name)
    if paste.error != "" {
        _cf_warn("Paste search unavailable: " -> paste.error)
    } elif paste.count > 0 {
        _cf_crit(str(paste.count) -> " paste mention(s) found — possible data leak")
        each hit in paste.results {
            _cf_field("  source", hit.source)
            _cf_field("  title",  hit.title)
            _cf_field("  date",   hit.date)
            _cf_divider()
        }
    } else {
        _cf_ok("No paste leaks found for this name")
    }

    compute("")
    return {
        "name":      name,
        "first":     first,
        "last":      last,
        "usernames": usernames,
        "pastes":    paste.count
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  2. emailIntel(email)
//  Full investigation of an email address:
//  syntax validation, domain DNS/MX, breach check, paste search,
//  disposable provider detection, and corporate vs personal classification.
// ══════════════════════════════════════════════════════════════════════════

probe emailIntel(email) {
    _cf_banner("EMAIL INTELLIGENCE — " -> email)

    // ── Syntax check ──────────────────────────────────────────────────
    _cf_hdr("SYNTAX & VALIDATION")
    let ev = emailval(email)
    if ev.error != "" {
        _cf_crit("Invalid email address: " -> ev.error)
        return { "email": email, "valid": false, "error": ev.error }
    }

    _cf_field("Email",    email)
    _cf_field("Format",   ev.format)
    _cf_field("Domain",   ev.domain)
    _cf_field("Username", ev.username)

    if ev.valid {
        _cf_ok("Syntax is valid")
    } else {
        _cf_warn("Syntax issues detected")
    }

    // ── Disposable / known freemail classification ────────────────────
    _cf_hdr("PROVIDER CLASSIFICATION")
    let domLow = lower(ev.domain)

    let disposables = [
        "mailinator.com", "guerrillamail.com", "tempmail.com", "throwam.com",
        "10minutemail.com", "yopmail.com", "trashmail.com", "sharklasers.com",
        "guerrillamailblock.com", "grr.la", "spam4.me", "fakeinbox.com",
        "maildrop.cc", "dispostable.com", "mailnull.com", "spamgourmet.com",
        "mytemp.email", "temp-mail.org", "discard.email", "mailnesia.com"
    ]

    let freemail = [
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
        "icloud.com", "protonmail.com", "proton.me", "tutanota.com",
        "aol.com", "mail.com", "zoho.com", "yandex.com", "gmx.com",
        "fastmail.com", "hey.com", "pm.me"
    ]

    let isDisposable = false
    each d in disposables {
        if domLow == d { isDisposable = true }
    }

    let isFreemail = false
    each f in freemail {
        if domLow == f { isFreemail = true }
    }

    if isDisposable {
        _cf_crit("DISPOSABLE address — high risk, likely throwaway account")
        _cf_field("Type", "Disposable / Temporary")
    } elif isFreemail {
        _cf_info("Free webmail provider — personal account")
        _cf_field("Type", "Personal (freemail)")
    } else {
        _cf_ok("Custom domain — likely corporate or personal domain email")
        _cf_field("Type", "Custom domain (corporate / personal)")
    }

    // ── Domain DNS + MX ───────────────────────────────────────────────
    _cf_hdr("DOMAIN DNS & MAIL SERVERS")
    let dns = resolve(ev.domain)
    if dns.error != "" {
        _cf_crit("Domain does not resolve — email cannot receive mail")
    } else {
        _cf_field("Domain IPs",  str(len(dns.ips)) -> " found")
        each ip in dns.ips { _cf_info("A record: " -> ip) }
        if len(dns.mx) > 0 {
            _cf_ok(str(len(dns.mx)) -> " MX record(s) found — domain accepts email")
            each mx in dns.mx { _cf_field("  MX", mx) }
        } else {
            _cf_warn("No MX records — domain may not accept email")
        }
        if len(dns.txt) > 0 {
            _cf_info("TXT records (SPF/DKIM):")
            each t in dns.txt {
                if contains(lower(t), "spf") or contains(lower(t), "dkim") or
                   contains(lower(t), "dmarc") {
                    _cf_field("  TXT", t)
                }
            }
        }
    }

    // ── Geo of mail server ────────────────────────────────────────────
    if len(dns.ips) > 0 {
        _cf_hdr("MAIL SERVER LOCATION")
        let geo = geolocate(dns.ips[0])
        _cf_field("Server IP",  dns.ips[0])
        _cf_field("Country",    geo.country)
        _cf_field("City",       geo.city)
        _cf_field("ISP / Org",  geo.org)
        _cf_field("ASN",        geo.asn)
    }

    // ── Paste leak search ─────────────────────────────────────────────
    _cf_hdr("BREACH & PASTE SEARCH")
    let paste = pastefind(email)
    if paste.error != "" {
        _cf_warn("Paste search unavailable: " -> paste.error)
    } elif paste.count > 0 {
        _cf_crit(str(paste.count) -> " paste(s) found — address may be in leaked data")
        each hit in paste.results {
            _cf_field("  source", hit.source)
            _cf_field("  title",  hit.title)
            _cf_field("  date",   hit.date)
        }
        _cf_info("Check full breach history: https://haveibeenpwned.com/account/" -> ev.username)
    } else {
        _cf_ok("No pastes found — check manually at haveibeenpwned.com")
    }

    compute("")
    return {
        "email":       email,
        "valid":       ev.valid,
        "domain":      ev.domain,
        "username":    ev.username,
        "disposable":  isDisposable,
        "freemail":    isFreemail,
        "mx_count":    len(dns.mx),
        "paste_count": paste.count
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  3. phoneIntel(number)
//  Phone number OSINT: carrier lookup, country, line type, format check.
// ══════════════════════════════════════════════════════════════════════════

probe phoneIntel(number) {
    _cf_banner("PHONE INTELLIGENCE — " -> number)

    let ph = phoninfo(number)

    _cf_hdr("NUMBER ANALYSIS")
    _cf_field("Raw Input",    number)
    _cf_field("Country",      ph.country)
    _cf_field("Country Code", ph.country_code)
    _cf_field("Carrier",      ph.carrier)
    _cf_field("Line Type",    ph.line_type)
    _cf_field("Valid",        str(ph.valid))
    _cf_field("E.164 Format", ph.e164)
    _cf_field("Local Format", ph.local)

    _cf_hdr("RISK INDICATORS")
    if ph.line_type == "VOIP" or ph.line_type == "voip" {
        _cf_warn("VOIP number — easy to obtain anonymously, higher fraud risk")
    } elif ph.line_type == "prepaid" or ph.line_type == "PREPAID" {
        _cf_warn("Prepaid/burner number — no registration required in many countries")
    } elif ph.line_type == "mobile" or ph.line_type == "MOBILE" {
        _cf_ok("Mobile number")
    } elif ph.line_type == "landline" or ph.line_type == "LANDLINE" {
        _cf_ok("Landline — typically tied to a fixed address")
    }

    if not ph.valid {
        _cf_crit("Number is INVALID — check format or country code")
    }

    _cf_hdr("OPEN SOURCE SEARCH LINKS")
    let cleaned = ""
    scan (let i = 0; i < len(number); i++) {
        let c = slice(number, i, i+1)
        if c != " " and c != "-" and c != "(" and c != ")" {
            cleaned = cleaned -> c
        }
    }
    compute("    Google     : https://www.google.com/search?q=%22" -> cleaned -> "%22")
    compute("    Truecaller : https://www.truecaller.com/search/" -> ph.country_code -> "/" -> cleaned)
    compute("    WhoCalledMe: https://whocalledme.com/PhoneNumber/" -> cleaned)

    compute("")
    return {
        "number":      number,
        "country":     ph.country,
        "carrier":     ph.carrier,
        "line_type":   ph.line_type,
        "valid":       ph.valid,
        "e164":        ph.e164
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  4. domainProfile(domain)
//  Complete domain OSINT: DNS, WHOIS, registrar, TLS, hosting, MX,
//  SPF/DMARC, subdomain hints, and age-based risk scoring.
// ══════════════════════════════════════════════════════════════════════════

probe domainProfile(domain) {
    _cf_banner("DOMAIN PROFILE — " -> domain)

    let riskScore = 0

    // ── DNS ───────────────────────────────────────────────────────────
    _cf_hdr("DNS RECORDS")
    let dns = resolve(domain)
    if dns.error != "" {
        _cf_crit("Cannot resolve domain: " -> dns.error)
        return { "domain": domain, "error": dns.error }
    }

    _cf_field("Host",   dns.host)
    each ip in dns.ips { _cf_info("A record : " -> ip) }
    if dns.cname != "" { _cf_field("CNAME", dns.cname) }
    if len(dns.ns) > 0 {
        each ns in dns.ns { _cf_field("NS", ns) }
    }
    if len(dns.mx) > 0 {
        each mx in dns.mx { _cf_field("MX", mx) }
    }
    if len(dns.txt) > 0 {
        let hasSPF   = false
        let hasDMARC = false
        each t in dns.txt {
            if contains(lower(t), "v=spf")   { hasSPF   = true }
            if contains(lower(t), "v=dmarc") { hasDMARC = true }
        }
        if hasSPF   { _cf_ok("SPF record present")   } else { _cf_warn("No SPF record") }
        if hasDMARC { _cf_ok("DMARC record present") } else { _cf_warn("No DMARC record") }
    }

    // ── WHOIS ─────────────────────────────────────────────────────────
    _cf_hdr("WHOIS — REGISTRATION DATA")
    let wo = whois(domain)
    _cf_field("Registrar",   wo.registrar)
    _cf_field("Created",     wo.created)
    _cf_field("Updated",     wo.updated)
    _cf_field("Expires",     wo.expires)
    _cf_field("Name Servers", str(len(wo.nameservers)))

    if wo.privacy == true or wo.privacy == "true" {
        _cf_warn("WHOIS privacy enabled — registrant details hidden")
        riskScore = riskScore + 10
    }

    // ── Domain age risk ───────────────────────────────────────────────
    _cf_hdr("DOMAIN AGE ASSESSMENT")
    _cf_field("Registered", wo.created)
    _cf_info("New domains (< 90 days) are associated with phishing — verify manually")
    _cf_info("Domain age checker: https://whois.domaintools.com/" -> domain)

    // ── TLS certificate ───────────────────────────────────────────────
    _cf_hdr("TLS CERTIFICATE")
    let cert = certinfo(domain)
    if cert.error != "" {
        _cf_crit("No valid TLS certificate: " -> cert.error)
        riskScore = riskScore + 20
    } else {
        _cf_field("Subject",    cert.subject)
        _cf_field("Issuer",     cert.issuer)
        _cf_field("Valid From", cert.not_before)
        _cf_field("Expires",    cert.not_after)
        _cf_field("Days Left",  str(cert.days_left))
        if cert.days_left < 0 {
            _cf_crit("Certificate EXPIRED")
            riskScore = riskScore + 15
        } elif cert.days_left < 14 {
            _cf_warn("Certificate expires in " -> str(cert.days_left) -> " days")
        } else {
            _cf_ok("Certificate is valid")
        }
        if len(cert.sans) > 0 {
            _cf_info("SANs (" -> str(len(cert.sans)) -> " entries):")
            each san in cert.sans { _cf_field("  SAN", san) }
        }
    }

    // ── Hosting & geolocation ─────────────────────────────────────────
    _cf_hdr("HOSTING & GEOLOCATION")
    if len(dns.ips) > 0 {
        let geo = geolocate(dns.ips[0])
        let asn = asnlookup(dns.ips[0])
        _cf_field("IP",       dns.ips[0])
        _cf_field("Country",  geo.country)
        _cf_field("City",     geo.city)
        _cf_field("ISP",      geo.org)
        _cf_field("ASN",      asn.asn -> " " -> asn.name)
    }

    // ── Suspicious indicator check ────────────────────────────────────
    _cf_hdr("SUSPICIOUS INDICATORS")
    let flags = _cf_suspiciousDomain(domain)
    if len(flags) > 0 {
        each f in flags {
            _cf_warn(f)
            riskScore = riskScore + 20
        }
    } else {
        _cf_ok("No obvious suspicious indicators")
    }

    // ── Risk summary ──────────────────────────────────────────────────
    _cf_hdr("RISK SUMMARY")
    _cf_field("Risk Score", str(riskScore) -> "/100")
    _cf_field("Risk Level", _cf_riskLabel(riskScore))
    compute("")

    return {
        "domain":     domain,
        "ips":        dns.ips,
        "registrar":  wo.registrar,
        "created":    wo.created,
        "expires":    wo.expires,
        "tls_valid":  cert.error == "",
        "tls_days":   cert.days_left,
        "risk_score": riskScore,
        "risk_level": _cf_riskLabel(riskScore)
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  5. ipProfile(ip)
//  Deep IP investigation: geolocation, ASN, reverse DNS, open ports,
//  Tor/VPN heuristics, and abuse scoring.
// ══════════════════════════════════════════════════════════════════════════

probe ipProfile(ip) {
    _cf_banner("IP PROFILE — " -> ip)

    let riskScore = 0

    // ── Geolocation ───────────────────────────────────────────────────
    _cf_hdr("GEOLOCATION")
    let geo = geolocate(ip)
    _cf_field("IP",          ip)
    _cf_field("Country",     geo.country)
    _cf_field("Region",      geo.region)
    _cf_field("City",        geo.city)
    _cf_field("Latitude",    str(geo.lat))
    _cf_field("Longitude",   str(geo.lon))
    _cf_field("ISP / Org",   geo.org)
    _cf_field("Timezone",    geo.timezone)

    // ── ASN intelligence ──────────────────────────────────────────────
    _cf_hdr("ASN INTELLIGENCE")
    let asn = asnlookup(ip)
    _cf_field("ASN",         asn.asn)
    _cf_field("ASN Name",    asn.name)
    _cf_field("ASN Country", asn.country)
    _cf_field("BGP Prefix",  asn.prefix)

    // Flag known abuse-heavy ASNs
    let abuseASNs = {
        "AS9009":   "M247 — known VPN/proxy abuse",
        "AS16276":  "OVH — frequent abuse hosting",
        "AS24940":  "Hetzner — frequent scan source",
        "AS197695": "REG.RU — bulletproof hosting",
        "AS60781":  "LeaseWeb — frequent abuse",
        "AS209605": "UAB Host Baltic — bulletproof",
        "AS48721":  "Filanco LLC — bulletproof hosting",
        "AS400304": "CJSC Informtekhnika — abuse hosting"
    }
    if haskey(abuseASNs, asn.asn) {
        _cf_warn("Known abuse-heavy ASN: " -> abuseASNs[asn.asn])
        riskScore = riskScore + 30
    }

    // ── Reverse DNS ───────────────────────────────────────────────────
    _cf_hdr("REVERSE DNS")
    let rev = revdns(ip)
    if rev.ptr != "" {
        _cf_field("PTR Record", rev.ptr)
        let ptrLow = lower(rev.ptr)
        if contains(ptrLow, "tor-exit") or contains(ptrLow, "torexit") {
            _cf_crit("PTR indicates Tor exit node")
            riskScore = riskScore + 40
        } elif contains(ptrLow, "scanner") or contains(ptrLow, "shodan") or
              contains(ptrLow, "censys") or contains(ptrLow, "masscan") {
            _cf_crit("PTR indicates automated scanner")
            riskScore = riskScore + 35
        } elif contains(ptrLow, "vpn") or contains(ptrLow, "proxy") {
            _cf_warn("PTR suggests VPN or proxy service")
            riskScore = riskScore + 20
        } else {
            _cf_ok("PTR record looks benign")
        }
    } else {
        _cf_warn("No PTR record — may indicate dynamic/residential or unconfigured host")
    }

    // ── Open ports ────────────────────────────────────────────────────
    _cf_hdr("OPEN PORT SCAN")
    let scan = portscan(ip)
    if scan.error != "" {
        _cf_warn("Port scan failed: " -> scan.error)
    } else {
        _cf_field("Open Ports", str(scan.open_count))
        let dangerPorts = {
            "23":    "Telnet — plaintext protocol",
            "445":   "SMB — ransomware attack surface",
            "3389":  "RDP — brute-force target",
            "5900":  "VNC — remote access",
            "6379":  "Redis — often auth-free",
            "9200":  "Elasticsearch — often auth-free",
            "27017": "MongoDB — often auth-free",
            "4444":  "Common C2/backdoor port",
            "5555":  "Android ADB — often unintended",
            "8443":  "Alternate HTTPS / mgmt panel"
        }
        each p in scan.ports {
            if p.state == "open" {
                let portStr = str(p.port)
                if haskey(dangerPorts, portStr) {
                    _cf_warn("PORT " -> portStr -> " open — " -> dangerPorts[portStr])
                    riskScore = riskScore + 15
                } else {
                    _cf_ok("PORT " -> portStr -> " (" -> p.service -> ") open")
                }
            }
        }
    }

    // ── Paste mention search ──────────────────────────────────────────
    _cf_hdr("PASTE & LEAK SEARCH")
    let paste = pastefind(ip)
    if paste.count > 0 {
        _cf_warn(str(paste.count) -> " paste mention(s) found — IP may be in leaked logs")
        riskScore = riskScore + 10
    } else {
        _cf_ok("No paste mentions found")
    }

    // ── Risk summary ──────────────────────────────────────────────────
    _cf_hdr("RISK SUMMARY")
    _cf_field("Risk Score", str(riskScore) -> "/100")
    _cf_field("Risk Level", _cf_riskLabel(riskScore))
    _cf_info("External verification: https://www.abuseipdb.com/check/" -> ip)
    _cf_info("Shodan lookup        : https://www.shodan.io/host/" -> ip)
    compute("")

    return {
        "ip":         ip,
        "country":    geo.country,
        "org":        geo.org,
        "asn":        asn.asn,
        "ptr":        rev.ptr,
        "open_ports": scan.open_count,
        "risk_score": riskScore,
        "risk_level": _cf_riskLabel(riskScore)
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  6. orgIntel(orgName)
//  Organisation OSINT: find associated domains, IP ranges, email format,
//  public job listings (for tech stack inference), and key personnel hints.
// ══════════════════════════════════════════════════════════════════════════

probe orgIntel(orgName) {
    _cf_banner("ORGANISATION INTEL — " -> orgName)

    let orgLow    = lower(orgName)
    let orgSlug   = ""
    scan (let i = 0; i < len(orgLow); i++) {
        let c = slice(orgLow, i, i+1)
        if c == " " { orgSlug = orgSlug -> "-" }
        else { orgSlug = orgSlug -> c }
    }

    // ── Domain guesses ────────────────────────────────────────────────
    _cf_hdr("LIKELY DOMAINS")
    let tlds = [".com", ".org", ".net", ".io", ".co", ".ai"]
    let domainGuesses = []
    each tld in tlds {
        domainGuesses = append(domainGuesses, orgSlug -> tld)
    }
    // Also try without hyphens
    let noHyphen = ""
    scan (let i = 0; i < len(orgSlug); i++) {
        let c = slice(orgSlug, i, i+1)
        if c != "-" { noHyphen = noHyphen -> c }
    }
    if noHyphen != orgSlug {
        each tld in tlds {
            domainGuesses = append(domainGuesses, noHyphen -> tld)
        }
    }

    _cf_info("Checking likely domain names:")
    each d in domainGuesses {
        let dns = resolve(d)
        if dns.error == "" and len(dns.ips) > 0 {
            _cf_ok(d -> "  →  " -> dns.ips[0] -> "  [RESOLVES]")
        }
    }

    // ── Email format research ─────────────────────────────────────────
    _cf_hdr("COMMON EMAIL FORMATS")
    _cf_info("Common patterns used by organisations:")
    compute("    first.last@<domain>")
    compute("    first@<domain>")
    compute("    flast@<domain>")
    compute("    firstlast@<domain>")
    _cf_info("Use https://hunter.io/search/" -> orgSlug -> " to verify format")

    // ── OSINT search links ────────────────────────────────────────────
    _cf_hdr("OPEN SOURCE RESEARCH LINKS")
    let q = ""
    scan (let i = 0; i < len(orgName); i++) {
        let c = slice(orgName, i, i+1)
        if c == " " { q = q -> "+" }
        else { q = q -> c }
    }
    compute("    LinkedIn    : https://linkedin.com/company/" -> orgSlug)
    compute("    Crunchbase  : https://crunchbase.com/organization/" -> orgSlug)
    compute("    GitHub Org  : https://github.com/" -> orgSlug)
    compute("    Shodan Org  : https://www.shodan.io/search?query=org%3A%22" -> q -> "%22")
    compute("    Censys      : https://search.censys.io/search?resource=hosts&q=autonomous_system.name%3A" -> q)
    compute("    Google Dork : https://www.google.com/search?q=site%3Alinkedin.com+%22" -> q -> "%22")
    compute("    OSINT Ind.  : https://osintindustries.com/?query=" -> q)

    // ── Technology hints from job listings ────────────────────────────
    _cf_hdr("TECH STACK INTEL (via job listings)")
    _cf_info("Job listings often reveal internal tech stack.")
    _cf_info("Search for tech-related keywords:")
    compute("    https://www.google.com/search?q=%22" -> q -> "%22+jobs+site%3Alinkedin.com")
    compute("    https://www.indeed.com/jobs?q=" -> q -> "+engineer")

    compute("")
    return {
        "org":     orgName,
        "slug":    orgSlug,
        "domains": domainGuesses
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  7. infraMap(domain)
//  Map the full infrastructure of a target: all IPs, CDN detection,
//  WAF fingerprinting, mail infrastructure, and related domains via cert SANs.
// ══════════════════════════════════════════════════════════════════════════

probe infraMap(domain) {
    _cf_banner("INFRASTRUCTURE MAP — " -> domain)

    // ── DNS resolution ────────────────────────────────────────────────
    _cf_hdr("ALL DNS RECORDS")
    let dns = resolve(domain)
    if dns.error != "" {
        _cf_crit("Cannot resolve: " -> dns.error)
        return { "domain": domain, "error": dns.error }
    }

    each ip in dns.ips      { _cf_field("A",    ip) }
    each ip in dns.ipv6     { _cf_field("AAAA", ip) }
    each mx in dns.mx       { _cf_field("MX",   mx) }
    each ns in dns.ns       { _cf_field("NS",   ns) }
    each t  in dns.txt      { _cf_field("TXT",  t)  }
    if dns.cname != ""      { _cf_field("CNAME", dns.cname) }

    // ── CDN detection via NS and CNAME ────────────────────────────────
    _cf_hdr("CDN / PROXY DETECTION")
    let cdnMap = {
        "cloudflare": "Cloudflare",
        "fastly":     "Fastly",
        "akamai":     "Akamai",
        "amazonaws":  "AWS CloudFront",
        "cloudfront": "AWS CloudFront",
        "azureedge":  "Azure CDN",
        "jsdelivr":   "jsDelivr",
        "sucuri":     "Sucuri WAF",
        "incapsula":  "Imperva Incapsula",
        "stackpath":  "StackPath",
        "bunnycdn":   "Bunny CDN",
        "vercel":     "Vercel",
        "netlify":    "Netlify",
        "pages.dev":  "Cloudflare Pages",
        "github.io":  "GitHub Pages"
    }

    let detectedCDN = ""
    each ns in dns.ns {
        let nsLow = lower(ns)
        each key in cdnMap {
            if contains(nsLow, key) and detectedCDN == "" {
                detectedCDN = cdnMap[key]
            }
        }
    }
    if dns.cname != "" {
        let cLow = lower(dns.cname)
        each key in cdnMap {
            if contains(cLow, key) and detectedCDN == "" {
                detectedCDN = cdnMap[key]
            }
        }
    }

    if detectedCDN != "" {
        _cf_ok("CDN / Proxy detected: " -> detectedCDN)
        _cf_warn("Real origin IP may be hidden behind CDN")
    } else {
        _cf_info("No CDN fingerprinted — may be direct hosting")
    }

    // ── Mail infrastructure ───────────────────────────────────────────
    _cf_hdr("MAIL INFRASTRUCTURE")
    if len(dns.mx) == 0 {
        _cf_warn("No MX records — domain does not receive email")
    } else {
        each mx in dns.mx {
            let mxLow = lower(mx)
            let provider = "Unknown"
            if contains(mxLow, "google") or contains(mxLow, "gmail") {
                provider = "Google Workspace"
            } elif contains(mxLow, "outlook") or contains(mxLow, "microsoft") {
                provider = "Microsoft 365"
            } elif contains(mxLow, "mimecast") {
                provider = "Mimecast"
            } elif contains(mxLow, "proofpoint") {
                provider = "Proofpoint"
            } elif contains(mxLow, "mailgun") {
                provider = "Mailgun"
            } elif contains(mxLow, "sendgrid") {
                provider = "SendGrid"
            }
            _cf_field("MX (" -> provider -> ")", mx)
        }
    }

    // ── SAN-based domain discovery ────────────────────────────────────
    _cf_hdr("RELATED DOMAINS (via TLS Certificate SANs)")
    let cert = certinfo(domain)
    if cert.error == "" and len(cert.sans) > 0 {
        _cf_info(str(len(cert.sans)) -> " SAN entries found:")
        each san in cert.sans {
            if san != domain and san != "www." -> domain {
                _cf_field("  Related", san)
            }
        }
    } else {
        _cf_info("No SAN entries available")
    }

    // ── TLS chain ─────────────────────────────────────────────────────
    _cf_hdr("TLS CERTIFICATE CHAIN")
    let chain = tlschain(domain)
    if chain.error != "" {
        _cf_warn("TLS chain unavailable: " -> chain.error)
    } else {
        let depth = 0
        each c in chain.certs {
            _cf_field("  [" -> str(depth) -> "] Subject", c.subject)
            _cf_field("  [" -> str(depth) -> "] Issuer",  c.issuer)
            depth = depth + 1
        }
    }

    // ── Hosting geolocation ───────────────────────────────────────────
    if len(dns.ips) > 0 {
        _cf_hdr("HOSTING GEOLOCATION")
        each ip in dns.ips {
            let geo = geolocate(ip)
            let asn = asnlookup(ip)
            _cf_field("IP",      ip)
            _cf_field("Country", geo.country)
            _cf_field("Org",     geo.org)
            _cf_field("ASN",     asn.asn -> " " -> asn.name)
            _cf_divider()
        }
    }

    compute("")
    return {
        "domain":   domain,
        "ips":      dns.ips,
        "cdn":      detectedCDN,
        "mx_count": len(dns.mx),
        "san_count": len(cert.sans)
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  8. pasteMonitor(query)
//  Search paste sites for a keyword, email, IP, or domain.
//  Returns a structured list of hits with source, title, and date.
// ══════════════════════════════════════════════════════════════════════════

probe pasteMonitor(query) {
    _cf_banner("PASTE MONITOR — " -> query)

    _cf_hdr("SEARCHING PASTE SITES")
    _cf_info("Query: " -> query)

    let paste = pastefind(query)

    if paste.error != "" {
        _cf_warn("Paste search error: " -> paste.error)
        compute("")
        return { "query": query, "count": 0, "error": paste.error }
    }

    if paste.count == 0 {
        _cf_ok("No results found — query not detected in paste sites")
        compute("")
        return { "query": query, "count": 0, "results": [] }
    }

    _cf_crit(str(paste.count) -> " result(s) found — may indicate leaked data")
    _cf_divider()

    let results = []
    each hit in paste.results {
        _cf_field("Source",  hit.source)
        _cf_field("Title",   hit.title)
        _cf_field("Date",    hit.date)
        _cf_field("URL",     hit.url)
        if hit.snippet != "" {
            _cf_field("Excerpt", slice(hit.snippet, 0, 80) -> "...")
        }
        _cf_divider()
        results = append(results, hit)
    }

    _cf_hdr("RECOMMENDED ACTIONS")
    _cf_warn("If this is your data, consider:")
    compute("    1. Change affected passwords immediately")
    compute("    2. Enable 2FA on all associated accounts")
    compute("    3. Check https://haveibeenpwned.com for full breach history")
    compute("    4. Notify affected users if this is organisational data")

    compute("")
    return { "query": query, "count": paste.count, "results": results }
}

// ══════════════════════════════════════════════════════════════════════════
//  9. subdomainEnum(domain)
//  Enumerate subdomains using DNS brute force and certificate transparency.
//  Returns list of discovered subdomains with their IPs.
// ══════════════════════════════════════════════════════════════════════════

probe subdomainEnum(domain) {
    _cf_banner("SUBDOMAIN ENUMERATION — " -> domain)

    // ── DNS brute force ───────────────────────────────────────────────
    _cf_hdr("DNS BRUTE FORCE")
    _cf_info("Running wordlist-based subdomain discovery...")
    let brute = dnsbrute(domain)

    if brute.error != "" {
        _cf_warn("DNS brute force error: " -> brute.error)
    } else {
        _cf_field("Found", str(brute.count) -> " subdomains")
        each sub in brute.subdomains {
            _cf_ok(sub.name -> "  →  " -> sub.ip)
        }
    }

    // ── Cert transparency ─────────────────────────────────────────────
    _cf_hdr("CERTIFICATE TRANSPARENCY LOGS")
    _cf_info("Querying crt.sh for certificate transparency data...")
    _cf_info("URL: https://crt.sh/?q=%25." -> domain)
    _cf_info("This reveals all domains ever issued a cert — including internal ones")

    let cert = certinfo(domain)
    if cert.error == "" and len(cert.sans) > 0 {
        _cf_field("SANs found", str(len(cert.sans)))
        each san in cert.sans {
            if contains(san, domain) {
                _cf_ok("SAN: " -> san)
            }
        }
    }

    // ── Common subdomain check ────────────────────────────────────────
    _cf_hdr("COMMON SUBDOMAIN PROBE")
    let common = [
        "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
        "smtp", "secure", "vpn", "m", "shop", "ftp", "api", "dev", "staging",
        "test", "portal", "admin", "git", "beta", "cdn", "app", "docs",
        "status", "help", "support", "login", "auth", "sso", "old", "new",
        "internal", "intranet", "corp", "jira", "confluence", "jenkins",
        "ci", "build", "deploy", "monitor", "dashboard", "metrics"
    ]

    let found = []
    each sub in common {
        let fqdn = sub -> "." -> domain
        let dns  = resolve(fqdn)
        if dns.error == "" and len(dns.ips) > 0 {
            _cf_ok(fqdn -> "  →  " -> dns.ips[0])
            found = append(found, { "name": fqdn, "ip": dns.ips[0] })
        }
    }

    _cf_divider()
    _cf_field("Common subdomains found", str(len(found)))

    compute("")
    return {
        "domain":     domain,
        "brute_count": brute.count,
        "san_count":  len(cert.sans),
        "common":     found
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  10. sslIntel(domain)
//  Deep TLS/SSL intelligence: chain validation, cipher hints, cert age,
//  issuer reputation, SAN mining, and HSTS check.
// ══════════════════════════════════════════════════════════════════════════

probe sslIntel(domain) {
    _cf_banner("SSL/TLS INTELLIGENCE — " -> domain)

    // ── Certificate details ───────────────────────────────────────────
    _cf_hdr("CERTIFICATE DETAILS")
    let cert = certinfo(domain)
    if cert.error != "" {
        _cf_crit("Cannot retrieve certificate: " -> cert.error)
        return { "domain": domain, "error": cert.error }
    }

    _cf_field("Subject",        cert.subject)
    _cf_field("Issuer",         cert.issuer)
    _cf_field("Serial",         cert.serial)
    _cf_field("Valid From",     cert.not_before)
    _cf_field("Valid Until",    cert.not_after)
    _cf_field("Days Remaining", str(cert.days_left))
    _cf_field("Algorithm",      cert.sig_alg)
    _cf_field("Key Size",       cert.key_size)

    // ── Expiry risk ───────────────────────────────────────────────────
    _cf_hdr("EXPIRY RISK")
    if cert.days_left < 0 {
        _cf_crit("Certificate EXPIRED " -> str(cert.days_left * -1) -> " days ago")
    } elif cert.days_left <= 7 {
        _cf_crit("CRITICAL — expires in " -> str(cert.days_left) -> " days")
    } elif cert.days_left <= 30 {
        _cf_warn("WARNING — expires in " -> str(cert.days_left) -> " days")
    } else {
        _cf_ok("Certificate is valid (" -> str(cert.days_left) -> " days remaining)")
    }

    // ── Issuer reputation ─────────────────────────────────────────────
    _cf_hdr("ISSUER REPUTATION")
    let issuerLow = lower(cert.issuer)
    if contains(issuerLow, "let's encrypt") or contains(issuerLow, "letsencrypt") {
        _cf_ok("Let's Encrypt — free, automated, trusted CA")
        _cf_info("Note: both legitimate and phishing sites use Let's Encrypt")
    } elif contains(issuerLow, "digicert") {
        _cf_ok("DigiCert — enterprise trusted CA")
    } elif contains(issuerLow, "comodo") or contains(issuerLow, "sectigo") {
        _cf_ok("Sectigo/Comodo — widely trusted CA")
    } elif contains(issuerLow, "globalsign") {
        _cf_ok("GlobalSign — enterprise CA")
    } elif contains(issuerLow, "amazon") {
        _cf_ok("Amazon CA — typically AWS services")
    } elif contains(issuerLow, "google") {
        _cf_ok("Google Trust Services")
    } elif contains(issuerLow, "self-signed") or cert.issuer == cert.subject {
        _cf_warn("SELF-SIGNED certificate — not trusted by browsers")
    } else {
        _cf_info("Issuer: " -> cert.issuer)
    }

    // ── SAN analysis ──────────────────────────────────────────────────
    _cf_hdr("SUBJECT ALTERNATIVE NAMES (" -> str(len(cert.sans)) -> ")")
    if len(cert.sans) > 0 {
        each san in cert.sans { _cf_field("  SAN", san) }
        if len(cert.sans) > 50 {
            _cf_info("Large SAN count may indicate a shared/wildcard certificate")
        }
    } else {
        _cf_info("No SANs in certificate")
    }

    // ── Full chain ────────────────────────────────────────────────────
    _cf_hdr("CERTIFICATE CHAIN")
    let chain = tlschain(domain)
    if chain.error != "" {
        _cf_warn("Chain retrieval failed: " -> chain.error)
    } else {
        let depth = 0
        each c in chain.certs {
            compute("    [" -> str(depth) -> "] " -> c.subject)
            _cf_field("       Issuer",  c.issuer)
            _cf_field("       Expires", c.not_after)
            depth = depth + 1
        }
        if depth == 1 {
            _cf_warn("Single-cert chain — missing intermediate CA (may cause trust issues on some clients)")
        } else {
            _cf_ok("Full chain present (" -> str(depth) -> " certificates)")
        }
    }

    // ── HSTS check ────────────────────────────────────────────────────
    _cf_hdr("HSTS & SECURITY HEADERS")
    let h = headers("https://" -> domain)
    if h.error == "" {
        if h.hsts != "" {
            _cf_ok("HSTS present: " -> h.hsts)
        } else {
            _cf_warn("No HSTS header — site could be downgraded to HTTP")
        }
    }

    _cf_info("Grade check: https://www.ssllabs.com/ssltest/analyze.html?d=" -> domain)
    compute("")

    return {
        "domain":      domain,
        "issuer":      cert.issuer,
        "days_left":   cert.days_left,
        "san_count":   len(cert.sans),
        "chain_depth": len(chain.certs),
        "expired":     cert.days_left < 0
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  11. linkedAssets(domain)
//  Find all digital assets associated with a domain:
//  IPs, related domains from cert SANs, subdomains, mail servers,
//  and hosting provider summary.
// ══════════════════════════════════════════════════════════════════════════

probe linkedAssets(domain) {
    _cf_banner("LINKED ASSETS — " -> domain)

    let allIPs     = []
    let allDomains = []
    let allSubdoms = []

    // ── Primary resolution ────────────────────────────────────────────
    _cf_hdr("PRIMARY IP ASSETS")
    let dns = resolve(domain)
    if dns.error != "" {
        _cf_crit("Cannot resolve domain")
        return { "domain": domain, "error": dns.error }
    }
    each ip in dns.ips {
        allIPs = append(allIPs, ip)
        _cf_field("A", ip)
    }
    each ip in dns.ipv6 {
        _cf_field("AAAA", ip)
    }

    // ── NS server IPs ─────────────────────────────────────────────────
    _cf_hdr("NAMESERVER IPs")
    each ns in dns.ns {
        let nsDns = resolve(ns)
        if nsDns.error == "" and len(nsDns.ips) > 0 {
            allIPs = append(allIPs, nsDns.ips[0])
            _cf_field(ns, nsDns.ips[0])
        }
    }

    // ── MX server IPs ─────────────────────────────────────────────────
    _cf_hdr("MAIL SERVER IPs")
    each mx in dns.mx {
        let mxDns = resolve(mx)
        if mxDns.error == "" and len(mxDns.ips) > 0 {
            allIPs = append(allIPs, mxDns.ips[0])
            _cf_field(mx, mxDns.ips[0])
        }
    }

    // ── Related domains from cert SANs ────────────────────────────────
    _cf_hdr("RELATED DOMAINS (Certificate SANs)")
    let cert = certinfo(domain)
    if cert.error == "" {
        each san in cert.sans {
            if san != domain {
                allDomains = append(allDomains, san)
                _cf_ok(san)
            }
        }
    }

    // ── Quick subdomain probe ─────────────────────────────────────────
    _cf_hdr("DISCOVERED SUBDOMAINS")
    let common = [
        "www", "api", "dev", "staging", "admin", "mail", "vpn",
        "remote", "git", "cdn", "app", "portal", "auth", "docs"
    ]
    each sub in common {
        let fqdn   = sub -> "." -> domain
        let subDns = resolve(fqdn)
        if subDns.error == "" and len(subDns.ips) > 0 {
            allSubdoms = append(allSubdoms, fqdn)
            allIPs     = append(allIPs, subDns.ips[0])
            _cf_ok(fqdn -> "  →  " -> subDns.ips[0])
        }
    }

    // ── Unique hosting providers ──────────────────────────────────────
    _cf_hdr("HOSTING PROVIDER SUMMARY")
    each ip in allIPs {
        let geo = geolocate(ip)
        let asn = asnlookup(ip)
        _cf_field(ip, geo.org -> " [" -> asn.asn -> "] " -> geo.country)
    }

    _cf_hdr("ASSET SUMMARY")
    _cf_field("Primary IPs",      str(len(dns.ips)))
    _cf_field("Related Domains",  str(len(allDomains)))
    _cf_field("Subdomains found", str(len(allSubdoms)))
    _cf_field("Total IPs mapped", str(len(allIPs)))
    compute("")

    return {
        "domain":   domain,
        "ips":      allIPs,
        "related":  allDomains,
        "subdoms":  allSubdoms
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  12. fullReport(target)
//  Auto-detects the type of the target (IP, domain, email, phone, name)
//  and runs the appropriate probes. One command for everything.
// ══════════════════════════════════════════════════════════════════════════

probe fullReport(target) {
    _cf_banner("FULL OSINT REPORT — " -> target)
    _cf_info("Auto-detecting target type...")

    let kind = _cf_targetType(target)
    _cf_field("Detected Type", kind)
    _cf_divider()

    if kind == "ip" {
        ipProfile(target)
    } elif kind == "email" {
        emailIntel(target)
    } elif kind == "phone" {
        phoneIntel(target)
    } elif kind == "domain" {
        domainProfile(target)
        infraMap(target)
        subdomainEnum(target)
    } elif kind == "person" {
        personSearch(target)
    } else {
        _cf_warn("Could not determine target type — running domain profile as fallback")
        domainProfile(target)
    }

    compute("")
    compute("  ☕ Coffee OSINT report complete.")
    compute("")
}
