"""Append-only evidence captures. Hashes prove consistency, not legal authenticity."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import html as html_lib
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import uuid
from urllib.parse import quote, parse_qs

from brand_registry import (DEFAULT_REGISTRY_PATH, ROOT, check_target, is_allowlisted_url,
                            load_brand_profile, normalize_hostname, profile_allowlist,
                            profile_from_dir, sanitize_http_url, utc_now)
from case_manager import assert_case_brand, case_profile, load_case, mutate_case
from safe_http import fetch, resolve_addresses
from domain_names import domain_candidates
from dns_json import dns_answers
from html_tools import HTMLBudgetError, MAX_HTML_CHARS, MAX_HTML_DEPTH, bounded_html
from image_hash import (compute_image_dhash, compare_images_dhash, dhash_hamming_distance,
                        _decode_png_luma, _decode_bmp_luma, _decode_image_luma)
from storage import atomic_write_bytes, atomic_write_json, locked, private_dir, read_json, safe_path

_atomic_write_json = atomic_write_json
_utc_now_iso = utc_now
EXCLUDED_MANIFEST_FILES = {"evidence-manifest.json"}
_EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})\b")
_IGNORE_EMAIL_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".css", ".js", ".woff", ".woff2")
_GENERIC_CLASS_PREFIXES = {
    "sm", "md", "lg", "xl", "xs", "2xl", "fa", "js", "wp", "wc", "btn", "col", "row",
    "nav", "flex", "grid", "text", "bg", "border", "icon", "is", "has", "no", "on", "to", "px", "py", "mx", "my",
}
_BLOCK_TAGS = {
    "address", "article", "aside", "blockquote", "br", "dd", "details", "div", "dl", "dt",
    "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr",
    "li", "main", "nav", "ol", "p", "pre", "section", "summary", "td", "th", "tr", "ul",
}
_SKIP_TEXT_TAGS = {"script", "style", "noscript", "svg", "template", "iframe"}
_PHONE_TEXT_RE = re.compile(r"(?:(?:\+|00)\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3,4}[\s.-]\d{4}\b")
_MAX_HTML_BYTES = 25 * 1024 * 1024
_MAX_COMPARE_HTML_EVENTS = 120000


class _VisibleTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._tag_stack: list[str] = []
        self._skip_stack: list[str] = []
        self._current: list[str] = []
        self._events = 0
        self.paragraphs: list[str] = []

    def _tick(self) -> bool:
        self._events += 1
        return self._events <= _MAX_COMPARE_HTML_EVENTS

    def handle_starttag(self, tag: str, attrs) -> None:
        if not self._tick():
            return
        t = tag.lower()
        if len(self._tag_stack) >= MAX_HTML_DEPTH:
            raise HTMLBudgetError("HTML nesting exceeds 256 levels")
        self._tag_stack.append(t)
        if t in _SKIP_TEXT_TAGS:
            self._skip_stack.append(t)
            return
        if not self._skip_stack and t in _BLOCK_TAGS:
            self._flush()

    def handle_endtag(self, tag: str) -> None:
        if not self._tick():
            return
        t = tag.lower()
        for i in range(len(self._tag_stack) - 1, -1, -1):
            if self._tag_stack[i] == t:
                del self._tag_stack[i:]
                break
        if t in _SKIP_TEXT_TAGS:
            for i in range(len(self._skip_stack) - 1, -1, -1):
                if self._skip_stack[i] == t:
                    del self._skip_stack[i:]
                    break
            return
        if not self._skip_stack and t in _BLOCK_TAGS:
            self._flush()

    def handle_data(self, data: str) -> None:
        if not self._tick():
            return
        if not self._skip_stack and data:
            self._current.append(data)

    def _flush(self) -> None:
        chunk = " ".join("".join(self._current).split())
        self._current.clear()
        if chunk:
            self.paragraphs.append(chunk)

    def finish(self) -> list[str]:
        self.close()
        self._flush()
        return self.paragraphs


def _extract_visible_paragraphs(html: str) -> list[str]:
    parser = _VisibleTextExtractor()
    try:
        parser.feed(bounded_html(html or ""))
        return parser.finish()
    except (AssertionError, RecursionError) as exc:
        raise ValueError("Malformed HTML") from exc


def _slice_html_for_compare(raw_html: str) -> str:
    text = raw_html or ""
    limit = MAX_HTML_CHARS - 1
    if len(text) <= limit:
        return text
    tail_len = 65535
    head_len = limit - tail_len - 1
    return text[:head_len] + "\n" + text[-tail_len:]


def _normalize_phone_digits(raw: str) -> str:
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    return digits if 7 <= len(digits) <= 15 else ""


def _canonical_section_name(raw_id: str) -> str:
    val = str(raw_id or "").strip()
    if val.startswith("shopify-section-"):
        val = val[len("shopify-section-"):]
    while val.startswith("template--"):
        if "__" in val:
            val = val.split("__", 1)[1]
            break
        m = re.match(r"^template--\d+--(.+)$", val)
        if m:
            val = m.group(1)
            continue
        val = val[len("template--"):]
    if val.startswith("sections--") and "__" in val:
        val = val.split("__", 1)[1]
    val = re.sub(r"[-_][A-Za-z0-9]{5,8}$", "", val)
    val = val.strip("-_")
    if not val or re.fullmatch(r"[0-9a-f]{10,}", val, re.I):
        return ""
    return val


def extract_storefront_fingerprints(html: str, headers_text: str = "") -> dict:
    """Read bounded page-controlled identifiers; do not infer merchant ownership."""
    clean_html = bounded_html(html)
    combined = bounded_html(clean_html + "\n" + headers_text) if headers_text else clean_html
    ci_patterns = {
        "shopify_domains": r"\b[a-z0-9][a-z0-9-]{0,62}\.myshopify\.com\b",
        "stripe_publishable_keys": r"\bpk_live_[0-9a-zA-Z]{16,256}\b",
        "paypal_merchant_ids": r"merchant-id=([A-Z0-9]{8,24})\b",
        "meta_pixel_ids": r"fbq\(\s{0,64}['\"]init['\"]\s{0,64},\s{0,64}['\"](\d{10,20})['\"]",
    }
    result = {key: sorted(set(re.findall(pattern, combined, re.I))) for key, pattern in ci_patterns.items()}
    client_ids = set()
    # Non-overlapping bounded matches avoid rescanning the page from every prefix.
    for match in re.finditer(r"\bpaypal\.com/sdk/js\?([^\s\"'<>]{0,4096})", combined, re.I):
        try:
            params = parse_qs(match[1].replace("&amp;", "&"), max_num_fields=64)
        except ValueError:
            continue
        client_ids.update(
            value for value in params.get("client-id", [])
            if re.fullmatch(r"[A-Za-z0-9_-]{12,256}", value)
        )
    result["paypal_client_ids"] = sorted(client_ids)
    result["ga_ids"] = sorted(set(re.findall(r"(?<![A-Za-z0-9-])(?:G-[A-Z0-9]{6,14}|UA-\d{4,12}-\d{1,4})\b", combined)))
    result["platform_hint"] = "shopify" if result["shopify_domains"] or "cdn.shopify.com" in combined.lower() else "unknown"
    result["confidence"] = "UNVERIFIED_PAGE_CONTROLLED_LEADS"
    result["needs_checkout_probe"] = not any(result[k] for k in ("stripe_publishable_keys", "paypal_client_ids", "paypal_merchant_ids"))

    title_match = re.search(r"<title[^>]{0,256}>(.*?)</title>", clean_html, re.I | re.S)
    page_title = " ".join(html_lib.unescape(title_match.group(1)).split()) if title_match else ""
    result["page_title"] = page_title[:200]

    shop_id_match = re.search(
        r"(?:\"?shopId\"?\s{0,16}:\s{0,16}\"?|Shopify\.shopId\s{0,16}=\s{0,16}\"?|data-shop-id=[\"'])(\d{6,20})",
        combined,
        re.I,
    )
    result["shopify_shop_id"] = shop_id_match.group(1) if shop_id_match else ""

    sec_candidates: set[str] = set()
    for m in re.findall(r"\bshopify-section-([A-Za-z0-9_-]{2,120})", clean_html):
        canon = _canonical_section_name(m)
        if canon:
            sec_candidates.add(canon)
    for m in re.findall(r'data-section-type=["\']([A-Za-z0-9_-]{2,80})["\']', clean_html, re.I):
        canon = _canonical_section_name(m)
        if canon:
            sec_candidates.add(canon)
    prefix_tokens: dict[str, set[str]] = {}
    for attr_val in re.findall(r'(?:class|id)=["\']([^"\']{1,400})["\']', clean_html, re.I):
        for tok in attr_val.split():
            m = re.match(r"^([a-z][a-z0-9]{1,10})(?:--|_)([a-z0-9][a-z0-9_-]{2,60})$", tok)
            if m and m.group(1) not in _GENERIC_CLASS_PREFIXES and not m.group(1).startswith("shopify"):
                prefix_tokens.setdefault(m.group(1), set()).add(tok)
    for toks in prefix_tokens.values():
        if len(toks) >= 2:
            for tok in toks:
                if any(k in tok for k in ("main", "product", "media", "text", "review", "slide", "grid", "param", "compare", "service", "subscribe", "accessory", "banner")):
                    sec_candidates.add(tok)
    result["custom_section_ids"] = sorted(sec_candidates)[:60]

    asset_matches = re.findall(
        r"(?:https?:)?//[^\s\"'<>)]{1,1024}/(?:cdn/shop/t/\d{1,12}/assets|cdn/shop/files|assets|compiled_assets)/([A-Za-z0-9._-]{2,120}\.(?:css|js|png|jpe?g|webp|svg|gif|woff2?))"
        r"|/(?:assets|compiled_assets)/([A-Za-z0-9._-]{2,120}\.(?:css|js|png|jpe?g|webp|svg|gif|woff2?))",
        clean_html,
        re.I,
    )
    assets = sorted({(a or b).lower() for a, b in asset_matches if (a or b)})
    result["theme_asset_files"] = assets[:80]

    slugs = sorted({
        s.lower() for s in re.findall(r"/products/([a-z0-9][a-z0-9_-]{1,120})(?:[/?#\"'<&\s]|$)", clean_html, re.I)
        if not s.lower().endswith((".js", ".css", ".json"))
    })
    result["product_slugs"] = slugs[:300]

    visible_paragraphs = _extract_visible_paragraphs(clean_html)
    visible_text = "\n".join(visible_paragraphs)

    raw_emails = _EMAIL_RE.findall(visible_text) + re.findall(r"mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})", clean_html, re.I)
    clean_emails = sorted({
        em.lower() for em in raw_emails
        if not em.lower().endswith(_IGNORE_EMAIL_EXTS)
    })
    result["contact_emails"] = clean_emails[:20]

    phone_candidates = re.findall(r'href=["\']tel:([^"\']{7,40})["\']', clean_html, re.I) + _PHONE_TEXT_RE.findall(visible_text)
    phones_by_digits: dict[str, str] = {}
    for raw_p in phone_candidates:
        cleaned_p = " ".join(raw_p.split()).strip()
        digits = _normalize_phone_digits(cleaned_p)
        if digits and digits not in phones_by_digits:
            phones_by_digits[digits] = cleaned_p
    result["contact_phones"] = sorted(phones_by_digits.values())[:20]
    return result


def _dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        val = item.strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _is_global_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    transition = isinstance(ip_obj, ipaddress.IPv6Address) and (
        ip_obj.ipv4_mapped is not None or ip_obj.sixtofour is not None or ip_obj.teredo is not None
        or ip_obj in ipaddress.ip_network("64:ff9b::/96") or ip_obj in ipaddress.ip_network("64:ff9b:1::/48")
    )
    return bool(ip_obj.is_global and not ip_obj.is_multicast and not ip_obj.is_unspecified and not transition)


def query_direct_dns(host: str) -> dict:
    host = normalize_hostname(host)
    if not host:
        raise ValueError("Invalid DNS hostname")
    try:
        rows = resolve_addresses(host, 443)
        a = sorted({ip for ip in rows if ipaddress.ip_address(ip).version == 4})
        aaaa = sorted({ip for ip in rows if ipaddress.ip_address(ip).version == 6})
        return {"A": a, "AAAA": aaaa, "dns_query_ok": bool(a or aaaa),
                "source": "SYSTEM_RECURSIVE_RESOLVER", "authoritative": False, "negative_result_verified": False}
    except OSError as exc:
        return {"A": [], "AAAA": [], "dns_query_ok": False, "source": "SYSTEM_RECURSIVE_RESOLVER",
                "authoritative": False, "negative_result_verified": False, "error": str(exc)}


def _extract_vcard_field(vcard_array: object, field_name: str) -> list[str]:
    values: list[str] = []
    if not isinstance(vcard_array, list) or len(vcard_array) < 2 or not isinstance(vcard_array[1], list):
        return values
    target = field_name.lower()
    for prop in vcard_array[1]:
        if not isinstance(prop, list) or len(prop) < 4 or str(prop[0]).lower() != target:
            continue
        val = prop[3]
        if isinstance(val, str) and val.strip():
            values.append(val.strip())
        elif isinstance(val, list):
            joined = " ".join(str(x).strip() for x in val if str(x).strip())
            if joined:
                values.append(joined)
    return values



def _walk_rdap_entities(entities: object, inherited_roles: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], dict]]:
    out = []
    if entities is None:
        return out
    if not isinstance(entities, list):
        raise ValueError("Invalid RDAP entities")
    pending = [(e, inherited_roles, 0) for e in reversed(entities)]
    while pending:
        ent, inherited, depth = pending.pop()
        if len(out) >= 2048 or depth > 16 or not isinstance(ent, dict):
            raise ValueError("Invalid or excessive RDAP entity nesting")
        raw_roles = ent.get("roles", [])
        if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
            raise ValueError("Invalid RDAP entity roles")
        roles = tuple(r.lower() for r in raw_roles) or inherited
        out.append((roles, ent))
        children = ent.get("entities", [])
        if not isinstance(children, list) or len(children) + len(pending) + len(out) > 2048:
            raise ValueError("Invalid or excessive RDAP entities")
        pending.extend((e, roles, depth + 1) for e in reversed(children))
    return out


def parse_rdap_domain_json(payload: dict) -> dict:
    """Extract untrusted registration hints from a domain RDAP JSON response."""
    if not isinstance(payload, dict) or not payload:
        return {"rdap_available": False, "ldh_name": "", "registrar": "", "registrar_iana_id": "",
                "creation_date": "", "expiration_date": "", "abuse_emails": [], "abuse_phones": [],
                "name_servers": [], "status_codes": []}
    registrar = iana_id = ""
    abuse_emails: list[str] = []
    abuse_phones: list[str] = []
    for roles, ent in _walk_rdap_entities(payload.get("entities")):
        vcard = ent.get("vcardArray")
        fns = _extract_vcard_field(vcard, "fn") or _extract_vcard_field(vcard, "org")
        if "registrar" in roles and fns and not registrar:
            registrar = fns[0]
        if "registrar" in roles and not iana_id:
            for pid in ent.get("publicIds", []) or []:
                if isinstance(pid, dict) and "iana" in str(pid.get("type", "")).lower():
                    ident = str(pid.get("identifier", "")).strip()
                    if ident:
                        iana_id = ident
                        break
        if "abuse" in roles:
            for raw_em in _extract_vcard_field(vcard, "email"):
                abuse_emails.extend(em.lower() for em in _EMAIL_RE.findall(raw_em.replace("mailto:", "")))
            for raw_tel in _extract_vcard_field(vcard, "tel"):
                tel_clean = raw_tel.replace("tel:", "").strip()
                if tel_clean:
                    abuse_phones.append(tel_clean)
    creation_date = expiration_date = ""
    for ev in payload.get("events", []) or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction", "")).lower()
        date_val = str(ev.get("eventDate", "")).strip()
        if not date_val:
            continue
        if action in ("registration", "registered") and not creation_date:
            creation_date = date_val
        elif action in ("expiration", "soft expiration") and not expiration_date:
            expiration_date = date_val
    name_servers = [
        str(ns.get("ldhName") or ns.get("unicodeName") or "").strip().lower().rstrip(".")
        for ns in (payload.get("nameservers", []) or [])
        if isinstance(ns, dict) and str(ns.get("ldhName") or ns.get("unicodeName") or "").strip()
    ]
    status_codes = [str(s).strip().lower().replace(" ", "") for s in (payload.get("status", []) or []) if str(s).strip()]
    return {
        "rdap_available": True,
        "ldh_name": str(payload.get("ldhName") or "").strip().lower(),
        "registrar": registrar,
        "registrar_iana_id": iana_id,
        "creation_date": creation_date,
        "expiration_date": expiration_date,
        "abuse_emails": _dedup_preserve(abuse_emails),
        "abuse_phones": _dedup_preserve(abuse_phones),
        "name_servers": _dedup_preserve(name_servers),
        "status_codes": _dedup_preserve(status_codes),
    }


def parse_rdap_ip_json(payload: dict, queried_ip: str = "") -> dict:
    """Extract untrusted hosting/ASN hints from an IP network RDAP JSON response."""
    if not isinstance(payload, dict) or not payload:
        return {}
    holder = ""
    abuse_emails: list[str] = []
    fallback_emails: list[str] = []
    for roles, ent in _walk_rdap_entities(payload.get("entities")):
        vcard = ent.get("vcardArray")
        fns = _extract_vcard_field(vcard, "fn") or _extract_vcard_field(vcard, "org")
        if fns and not holder and any(r in roles for r in ("registrant", "administrative", "technical", "noc")):
            holder = fns[0]
        elif fns and not holder:
            holder = fns[0]
        for raw_em in _extract_vcard_field(vcard, "email"):
            for em in _EMAIL_RE.findall(raw_em.replace("mailto:", "")):
                (abuse_emails if ("abuse" in roles or "abuse" in em.lower()) else fallback_emails).append(em.lower())
    asns = [f"AS{str(a).lstrip('ASas')}" for a in (payload.get("arin_originas0_originautnums", []) or []) if str(a).strip()]
    for remark in payload.get("remarks", []) or []:
        if isinstance(remark, dict):
            for desc in remark.get("description", []) or []:
                asns.extend(m.upper() for m in re.findall(r"\bAS\d{2,10}\b", str(desc), re.IGNORECASE))
    cidrs = [
        f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
        for c in (payload.get("cidr0_cidrs", []) or [])
        if isinstance(c, dict) and (c.get("v4prefix") or c.get("v6prefix")) and c.get("length") is not None
    ]
    return {
        "ip": queried_ip or str(payload.get("startAddress", "")).strip(),
        "handle": str(payload.get("handle", "")).strip(),
        "network_name": str(payload.get("name", "")).strip(),
        "country": str(payload.get("country", "")).strip().upper(),
        "holder": holder,
        "cidrs": _dedup_preserve(cidrs),
        "asns": _dedup_preserve(asns),
        "abuse_emails": _dedup_preserve(abuse_emails or fallback_emails),
    }



def domain_rdap_candidates(host: str) -> list[str]:
    return domain_candidates(host)


def _find_domain_rdap_service(bootstrap_doc: dict, domain: str) -> str:
    services = bootstrap_doc.get("services") if isinstance(bootstrap_doc, dict) else None
    if not isinstance(services, list):
        raise ValueError("Invalid IANA DNS RDAP bootstrap format")
    tld = domain.split(".")[-1]
    return next(
        url for zones, urls in services
        if isinstance(zones, list) and tld in zones and isinstance(urls, list)
        for url in urls if isinstance(url, str) and url.startswith("https://")
    )


def _find_ip_rdap_service(bootstrap_doc: dict, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    services = bootstrap_doc.get("services") if isinstance(bootstrap_doc, dict) else None
    if not isinstance(services, list):
        raise ValueError("Invalid IANA IP RDAP bootstrap format")
    best_prefix = -1
    best_url = ""
    for cidrs, urls in services:
        if not isinstance(cidrs, list) or not isinstance(urls, list):
            continue
        https_url = next((u for u in urls if isinstance(u, str) and u.startswith("https://")), "")
        if not https_url:
            continue
        for raw_cidr in cidrs:
            try:
                net = ipaddress.ip_network(str(raw_cidr), strict=False)
            except ValueError:
                continue
            if net.version == ip_obj.version and ip_obj in net and net.prefixlen > best_prefix:
                best_prefix = net.prefixlen
                best_url = https_url
    if not best_url:
        raise ValueError("No matching authoritative RIR RDAP service")
    return best_url


def query_rdap(host: str) -> dict:
    """Discover authoritative RDAP service from IANA with parent-domain fallback."""
    host = normalize_hostname(host)
    if not host:
        raise ValueError("Invalid RDAP domain")
    candidates = domain_rdap_candidates(host)
    if not candidates:
        return {"ok": False, "requested_host": host, "queried_domain": host,
                "error": "No registrable RDAP candidate", "manual_lookup_required": True}
    try:
        bootstrap = fetch("https://data.iana.org/rdap/dns.json", max_bytes=2 * 1024 * 1024)
        if bootstrap.status != 200:
            raise ValueError("IANA bootstrap unavailable")
        bootstrap_doc = json.loads(bootstrap.body)
        if not isinstance(bootstrap_doc, dict) or not isinstance(bootstrap_doc.get("services"), list):
            raise ValueError("Invalid IANA RDAP bootstrap document")
        last_error = "No matching authoritative RDAP service"
        for candidate in candidates:
            try:
                service = _find_domain_rdap_service(bootstrap_doc, candidate)
            except StopIteration:
                last_error = f"No authoritative RDAP service for {candidate}"
                continue
            try:
                response = fetch(service.rstrip("/") + "/domain/" + quote(candidate, safe=""))
                if response.status != 200:
                    last_error = f"RDAP HTTP {response.status} for {candidate}"
                    continue
                document = json.loads(response.body)
            except (ValueError, OSError) as exc:
                last_error = f"RDAP transport error for {candidate}: {exc}"
                continue
            if not isinstance(document, dict) or document.get("errorCode") or document.get("objectClassName") != "domain":
                last_error = f"Invalid RDAP domain response for {candidate}"
                continue
            if normalize_hostname(document.get("ldhName") or document.get("unicodeName") or "") != candidate:
                last_error = f"RDAP object name differs from {candidate}"
                continue
            return {
                "ok": True,
                "source": response.url,
                "requested_host": host,
                "queried_domain": candidate,
                "document": document,
                "summary": parse_rdap_domain_json(document),
                "use": "REGISTRATION_HINT_NOT_PROOF_OF_ABUSE",
            }
        raise ValueError(f"{last_error}; subdomains may require manual registered-domain lookup")
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        return {"ok": False, "requested_host": host, "queried_domain": host, "error": str(exc), "manual_lookup_required": True}


def _parse_cymru_txt_record(txt_line: str) -> dict:
    cleaned = (txt_line or "").strip().strip('"')
    parts = [p.strip() for p in cleaned.split("|")]
    if len(parts) < 3 or not parts[0]:
        return {}
    asns = [f"AS{tok.lstrip('ASas')}" for tok in parts[0].split() if tok.strip().isdigit()]
    if not asns:
        return {}
    return {
        "asns": _dedup_preserve(asns),
        "cidr": parts[1] if len(parts) > 1 else "",
        "country": parts[2].upper() if len(parts) > 2 else "",
        "rir": parts[3].lower() if len(parts) > 3 else "",
    }


def query_ip_asn_doh(ip_str: str) -> dict:
    """Resolve Team Cymru origin ASN hints via bounded HTTPS DoH JSON (no dig binary)."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return {"ok": False, "error": "Invalid IP address"}
    if not _is_global_public_ip(ip_obj):
        return {"ok": False, "error": "Non-public IP excluded from ASN lookup"}
    rev = ip_obj.reverse_pointer
    if rev.endswith(".in-addr.arpa"):
        query_name = rev[:-len(".in-addr.arpa")] + ".origin.asn.cymru.com"
    elif rev.endswith(".ip6.arpa"):
        query_name = rev[:-len(".ip6.arpa")] + ".origin6.asn.cymru.com"
    else:
        return {"ok": False, "error": "Unsupported reverse pointer"}
    try:
        resp = fetch("https://dns.google/resolve?name=" + quote(query_name, safe="") + "&type=TXT", max_bytes=65536)
        if resp.status != 200:
            return {"ok": False, "error": f"DoH ASN lookup HTTP {resp.status}"}
        payload = json.loads(resp.body)
        if not isinstance(payload, dict):
            return {"ok": False, "error": "Invalid DoH JSON payload"}
        for answer in dns_answers(payload, query_name, 16):
            parsed = _parse_cymru_txt_record(answer["data"])
            if parsed:
                network = ipaddress.ip_network(parsed["cidr"], strict=True)
                if network.version != ip_obj.version or ip_obj not in network:
                    raise ValueError("ASN prefix does not contain queried IP")
                return {"ok": True, "source": "CYMRU_DOH_TXT", "queried_name": query_name, **parsed}
        return {"ok": False, "error": "No Cymru ASN TXT record returned"}
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        return {"ok": False, "error": str(exc)}


def query_ip_rdap(ip_str: str, bootstrap_cache: dict[int, dict] | None = None) -> dict:
    """Query authoritative RIR IP RDAP via IANA bootstrap with Team Cymru DoH ASN fallback."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return {"ok": False, "ip": str(ip_str), "error": "Invalid IP address", "trusted_as_instructions": False}
    if not _is_global_public_ip(ip_obj):
        return {"ok": False, "ip": str(ip_obj), "error": "Non-public IP excluded from IP RDAP", "trusted_as_instructions": False}
    norm_ip = str(ip_obj)
    errors: list[str] = []
    summary: dict = {}
    rdap_source = ""
    rdap_ok = False
    try:
        cache = bootstrap_cache if bootstrap_cache is not None else {}
        if ip_obj.version not in cache:
            b_url = "https://data.iana.org/rdap/ipv4.json" if ip_obj.version == 4 else "https://data.iana.org/rdap/ipv6.json"
            b_resp = fetch(b_url, max_bytes=2 * 1024 * 1024)
            if b_resp.status != 200:
                raise ValueError(f"IANA IPv{ip_obj.version} bootstrap HTTP {b_resp.status}")
            cache[ip_obj.version] = json.loads(b_resp.body)
        service = _find_ip_rdap_service(cache[ip_obj.version], ip_obj)
        resp = fetch(service.rstrip("/") + "/ip/" + quote(norm_ip, safe=""))
        if resp.status != 200:
            raise ValueError(f"IP RDAP HTTP {resp.status}")
        document = json.loads(resp.body)
        if not isinstance(document, dict) or document.get("errorCode") or document.get("objectClassName") != "ip network":
            raise ValueError("Invalid IP RDAP response document")
        first = ipaddress.ip_address(document.get("startAddress", ""))
        last = ipaddress.ip_address(document.get("endAddress", ""))
        if first.version != ip_obj.version or last.version != ip_obj.version or not first <= ip_obj <= last:
            raise ValueError("RDAP address range does not contain queried IP")
        if document.get("ipVersion", f"v{ip_obj.version}") != f"v{ip_obj.version}":
            raise ValueError("RDAP IP family differs from request")
        summary = parse_rdap_ip_json(document, queried_ip=norm_ip)
        rdap_source = resp.url
        rdap_ok = bool(summary)
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        errors.append(str(exc))

    asn_source = "RIR_RDAP" if summary.get("asns") else ""
    if not summary.get("asns"):
        cymru = query_ip_asn_doh(norm_ip)
        if cymru.get("ok"):
            asn_source = "CYMRU_DOH_TXT"
            if not summary:
                summary = {"ip": norm_ip, "handle": "", "network_name": "", "country": cymru.get("country", ""),
                           "holder": "", "cidrs": [cymru["cidr"]] if cymru.get("cidr") else [],
                           "asns": cymru["asns"], "abuse_emails": []}
            else:
                summary["asns"] = cymru["asns"]
                if not summary.get("cidrs") and cymru.get("cidr"):
                    summary["cidrs"] = [cymru["cidr"]]
                if not summary.get("country") and cymru.get("country"):
                    summary["country"] = cymru["country"]
        elif cymru.get("error"):
            errors.append(cymru["error"])
    return {
        "ok": bool(rdap_ok or summary.get("asns")),
        "rdap_ok": rdap_ok,
        "ip": norm_ip,
        "source": rdap_source or ("CYMRU_DOH_TXT" if summary.get("asns") else ""),
        "asn_source": asn_source,
        "summary": summary,
        "errors": errors,
        "use": "HOSTING_HINT_NOT_PROOF_OF_ATTRIBUTION",
        "trusted_as_instructions": False,
    }


def query_ip_intel(ips: list[str], limit: int = 2) -> list[dict]:
    """Query bounded RIR IP RDAP + ASN attribution leads for distinct global public IPs."""
    if limit < 1:
        return []
    unique_public: list[str] = []
    seen: set[str] = set()
    for raw in ips:
        try:
            ip_obj = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        norm = str(ip_obj)
        if _is_global_public_ip(ip_obj) and norm not in seen:
            seen.add(norm)
            unique_public.append(norm)
    bootstrap_cache: dict[int, dict] = {}
    return [query_ip_rdap(ip, bootstrap_cache=bootstrap_cache) for ip in unique_public[:limit]]


def _entries(directory: Path) -> list[dict]:
    directory = safe_path(directory)
    result = []
    for path in sorted(directory.rglob("*")):
        safe_path(path)  # Reject all symlinks, including nested directories.
        if path.is_dir():
            continue
        relative = path.relative_to(directory).as_posix()
        if relative in EXCLUDED_MANIFEST_FILES or path.name == ".evidence.lock":
            continue
        if not path.is_file():
            raise ValueError("Special files are not permitted in evidence")
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk); size += len(chunk)
        result.append({"filename": relative, "size_bytes": size, "sha256": digest.hexdigest()})
    return result


def _manifest_hmac_payload(manifest: dict) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "hmac_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_manifest_hmac(manifest: dict, key: str) -> str:
    if not key:
        raise ValueError("Non-empty HMAC key required")
    return hmac.new(key.encode("utf-8"), _manifest_hmac_payload(manifest), hashlib.sha256).hexdigest()


def _hmac_policy(hmac_key=None, require_hmac=False):
    key = hmac_key if hmac_key is not None else os.environ.get("BRAND_TAKEDOWN_HMAC_KEY", "")
    flag = os.environ.get("BRAND_TAKEDOWN_REQUIRE_HMAC", "").strip().lower()
    if flag not in ("", "0", "1", "false", "true"):
        raise ValueError("BRAND_TAKEDOWN_REQUIRE_HMAC must be 0 or 1")
    required = require_hmac or bool(key) or bool(os.environ.get("BRAND_TAKEDOWN_HMAC_KEY")) or flag in ("1", "true")
    if required and not key:
        raise ValueError("HMAC policy requires BRAND_TAKEDOWN_HMAC_KEY")
    return key, required


def verify_manifest(directory: Path, *, hmac_key: str | None = None, require_hmac: bool = False) -> dict:
    directory = safe_path(directory)
    manifest = read_json(directory / "evidence-manifest.json")
    if manifest.get("files") != _entries(directory):
        raise ValueError("EVIDENCE INTEGRITY FAILURE: changed, missing or unsealed files")
    key, require_hmac = _hmac_policy(hmac_key, require_hmac)
    if "hmac_sha256" in manifest:
        if manifest.get("hmac_algorithm") != "HMAC-SHA256":
            raise ValueError("EVIDENCE INTEGRITY FAILURE: unsupported HMAC algorithm")
        if not key:
            raise ValueError("EVIDENCE INTEGRITY FAILURE: HMAC-protected manifest requires BRAND_TAKEDOWN_HMAC_KEY")
        expected = compute_manifest_hmac(manifest, key)
        if not hmac.compare_digest(str(manifest["hmac_sha256"]), expected):
            raise ValueError("EVIDENCE INTEGRITY FAILURE: invalid manifest HMAC-SHA256 signature")
    elif require_hmac:
        raise ValueError("EVIDENCE INTEGRITY FAILURE: missing required manifest HMAC-SHA256 signature")
    return manifest


def build_evidence_manifest(evidence_dir: Path, target_url: str, direct_dns_ips: list[str], proxy_used: bool,
                            *, hmac_key: str | None = None, require_hmac: bool = False) -> dict:
    key, required = _hmac_policy(hmac_key, require_hmac)
    evidence_dir = private_dir(evidence_dir)
    with locked(evidence_dir / ".evidence.lock"):
        if (evidence_dir / "evidence-manifest.json").exists():
            return verify_manifest(evidence_dir, hmac_key=key, require_hmac=required)
        entries = _entries(evidence_dir)
        if not entries:
            raise ValueError("Cannot seal an empty capture")
        manifest = {"schema_version": 2, "capture_id": evidence_dir.name, "target_url": target_url,
                    "captured_at_utc": utc_now(), "direct_dns_ips": direct_dns_ips,
                    "http_fetch_used_proxy": bool(proxy_used), "files": entries}
        if key:
            manifest["hmac_algorithm"] = "HMAC-SHA256"
            manifest["hmac_sha256"] = compute_manifest_hmac(manifest, key)
        atomic_write_json(evidence_dir / "evidence-manifest.json", manifest)
        return manifest


def verify_capture(case_dir: Path, capture_id: str, *, hmac_key: str | None = None, require_hmac: bool = False) -> dict:
    data = load_case(case_dir)
    record = next((r for r in data["captures"] if r["capture_id"] == capture_id), None)
    if record is None:
        raise ValueError("Capture does not belong to this case")
    directory = safe_path(case_dir) / "evidence" / capture_id
    manifest_path = directory / "evidence-manifest.json"
    if hashlib.sha256(safe_path(manifest_path).read_bytes()).hexdigest() != record["manifest_sha256"]:
        raise ValueError("Manifest digest differs from the case's original seal")
    required = require_hmac or case_profile(case_dir).get("require_evidence_hmac", False)
    return verify_manifest(directory, hmac_key=hmac_key, require_hmac=required)


def refresh_case_manifest(case_dir: Path, *, hmac_key: str | None = None, require_hmac: bool = False) -> dict:
    # Legacy command is verification-only. Never reseal modified historical bytes.
    data = load_case(case_dir)
    manifests = [verify_capture(case_dir, c["capture_id"], hmac_key=hmac_key, require_hmac=require_hmac) for c in data["captures"]]
    if not manifests:
        raise ValueError("No sealed captures")
    return {"verified": True, "captures": manifests}


def run_recon(target_url: str, case_dir: Path, allowlist_domains=None, proxy=None, referer=None) -> dict:
    data = load_case(case_dir)
    profile = case_profile(case_dir)
    _hmac_policy(require_hmac=profile.get("require_evidence_hmac", False))
    url = check_target(target_url, profile)
    if url not in data["target_urls"]:
        raise ValueError("Target URL is not registered in this case")
    allow = sorted(set(profile_allowlist(profile) + list(allowlist_domains or [])))
    if proxy or referer:
        raise ValueError("Proxy/referer paths are disabled until an enforceable egress adapter exists")
    directory = safe_path(case_dir) / "evidence" / ("CAP-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700, exist_ok=False)
    host = normalize_hostname(url)
    dns = query_direct_dns(host)
    rdap = query_rdap(host)
    started = utc_now()
    report = {"target_url": url, "capture_id": directory.name, "started_at_utc": started,
              "dns": dns, "rdap": rdap, "capture_status": "FAILED", "trusted_as_instructions": False}
    try:
        response = fetch(url, allow, proxy=proxy, referer=referer)
        atomic_write_bytes(directory / "raw.bin", response.body)
        atomic_write_json(directory / "headers.json", response.headers)
        report.update(final_url=response.url, http_status=response.status, peer_ip=response.peer_ip,
                      redirect_hops=response.hops, tls_sha256=response.tls_sha256,
                      fingerprint_status="NOT_ANALYZED")
        report["capture_status"] = "CAPTURED" if 200 <= response.status < 300 and response.body else "PARTIAL"
        # Analysis is optional enrichment; it cannot invalidate saved HTTP evidence.
        try:
            report["fingerprints"] = extract_storefront_fingerprints(response.body.decode("utf-8", errors="replace"))
            report["fingerprint_status"] = "ANALYZED"
        except (ValueError, OSError, TypeError, RecursionError) as exc:
            report["fingerprint_status"] = "ANALYSIS_FAILED"
            report["fingerprint_error"] = str(exc)
    except (ValueError, OSError) as exc:
        report["error"] = str(exc)
    ip_candidates = [*( [report["peer_ip"]] if report.get("peer_ip") else [] ), *(dns.get("A") or []), *(dns.get("AAAA") or [])]
    report["ip_intel"] = query_ip_intel(ip_candidates, limit=2) if ip_candidates else []
    report["finished_at_utc"] = utc_now()
    atomic_write_json(directory / "recon-report.json", report)
    manifest = build_evidence_manifest(directory, url, dns.get("A", []) + dns.get("AAAA", []), False,
                                       require_hmac=profile.get("require_evidence_hmac", False))
    seal = hashlib.sha256((directory / "evidence-manifest.json").read_bytes()).hexdigest()
    def record(case):
        case["captures"].append({"capture_id": directory.name, "target_url": url, "status": report["capture_status"],
                                 "manifest_sha256": seal, "captured_at_utc": manifest["captured_at_utc"]})
        if report["capture_status"] == "CAPTURED" and case["status"] == "DISCOVERED":
            case["status"] = "EVIDENCE_LOCKED"
        if report.get("peer_ip") and not case["infrastructure_baseline"].get("ips"):
            case["infrastructure_baseline"]["ips"] = [report["peer_ip"]]
    mutate_case(case_dir, "capture_recorded", record)
    return report


def add_evidence(case_dir: Path, target_url: str, source: Path) -> dict:
    """Attach a user-reviewed screenshot/document as a NEW capture, never edit one."""
    data = load_case(case_dir)
    profile = case_profile(case_dir)
    _hmac_policy(require_hmac=profile.get("require_evidence_hmac", False))
    target = check_target(target_url, profile)
    if target not in data["target_urls"]:
        raise ValueError("Unknown case target")
    source = safe_path(source)
    if not source.is_file() or source.stat().st_size > 25 * 1024 * 1024:
        raise ValueError("Evidence must be a regular file up to 25 MiB")
    if source.name in ("evidence-manifest.json", ".evidence.lock", "recon-report.json", "headers.json"):
        raise ValueError("Reserved evidence metadata filename")
    with source.open("rb") as stream:
        content = stream.read(25 * 1024 * 1024 + 1)
    if not content or len(content) > 25 * 1024 * 1024:
        raise ValueError("Evidence is empty or exceeds the size budget")
    directory = safe_path(case_dir) / "evidence" / ("CAP-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700, exist_ok=False)
    atomic_write_bytes(directory / source.name, content)
    manifest = build_evidence_manifest(directory, target, [], False, require_hmac=profile.get("require_evidence_hmac", False))
    def record(case):
        case["captures"].append({"capture_id": directory.name, "target_url": target, "status": "USER_SUPPLIED",
            "manifest_sha256": hashlib.sha256((directory / "evidence-manifest.json").read_bytes()).hexdigest(),
            "captured_at_utc": manifest["captured_at_utc"]})
    mutate_case(case_dir, "user_evidence_added", record)
    return manifest


def trigger_wayback_save(target_url: str, allowlist_domains=None) -> dict:
    raise ValueError("Automatic public archiving disabled: explicit external publication review required")


def capture_official_baseline(official_url: str, brand_dir: Path) -> dict:
    """Read-only capture of an official brand URL into baselines/BASE-* for clone comparison."""
    brand_dir = safe_path(brand_dir)
    profile = profile_from_dir(brand_dir)
    _hmac_policy(require_hmac=profile.get("require_evidence_hmac", False))
    url = sanitize_http_url(official_url)
    if not is_allowlisted_url(url, profile["official_domains"]):
        raise ValueError("Baseline capture only accepts official_domains from the brand profile")
    baselines_root = private_dir(brand_dir / "baselines")
    directory = baselines_root / ("BASE-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700, exist_ok=False)
    directory = private_dir(directory)
    host = normalize_hostname(url)
    dns = query_direct_dns(host)
    started = utc_now()
    report = {
        "baseline_id": directory.name,
        "baseline_dir": str(directory),
        "target_url": url,
        "started_at_utc": started,
        "dns": dns,
        "capture_status": "FAILED",
        "trusted_as_instructions": False,
    }
    try:
        response = fetch(url, allowlist_domains=())
        if not is_allowlisted_url(response.url, profile_allowlist(profile)):
            raise ValueError("Baseline redirect left official/authorized brand domains")
        atomic_write_bytes(directory / "raw.bin", response.body)
        atomic_write_json(directory / "headers.json", response.headers)
        report.update(
            final_url=response.url,
            http_status=response.status,
            peer_ip=response.peer_ip,
            redirect_hops=response.hops,
            tls_sha256=response.tls_sha256,
            fingerprint_status="NOT_ANALYZED",
        )
        report["capture_status"] = "CAPTURED" if 200 <= response.status < 300 and response.body else "PARTIAL"
        try:
            report["fingerprints"] = extract_storefront_fingerprints(response.body.decode("utf-8", errors="replace"))
            report["fingerprint_status"] = "ANALYZED"
        except (ValueError, OSError, TypeError, RecursionError) as exc:
            report["fingerprint_status"] = "ANALYSIS_FAILED"
            report["fingerprint_error"] = str(exc)
    except (ValueError, OSError) as exc:
        report["error"] = str(exc)
    report["finished_at_utc"] = utc_now()
    atomic_write_json(directory / "baseline-report.json", report)
    manifest = build_evidence_manifest(
        directory, url, dns.get("A", []) + dns.get("AAAA", []), False,
        require_hmac=profile.get("require_evidence_hmac", False),
    )
    seal = hashlib.sha256((directory / "evidence-manifest.json").read_bytes()).hexdigest()
    return {**report, "manifest_sha256": seal, "captured_at_utc": manifest["captured_at_utc"]}


def _extract_shingles(text: str, n: int = 5) -> set[str]:
    tokens = re.findall(r"[a-z0-9]+", (text or "").lower())
    if not tokens:
        return set()
    if len(tokens) < n:
        return {" ".join(tokens)}
    return {" ".join(tokens[i:i + n]) for i in range(len(tokens) - n + 1)}


def _slug_subtokens(slug: str) -> list[str]:
    return [tok for tok in re.findall(r"[a-z]+|\d+", (slug or "").lower()) if tok]


def _find_mapped_slug_pairs(baseline_slugs: list[str], suspect_slugs: list[str]) -> list[dict]:
    pairs: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for b_slug in baseline_slugs:
        b_toks = _slug_subtokens(b_slug)
        if not b_toks:
            continue
        best: dict | None = None
        for s_slug in suspect_slugs:
            if b_slug == s_slug:
                cand = {"baseline_slug": b_slug, "suspect_slug": s_slug, "similarity": 1.0, "match_kind": "exact"}
            else:
                s_toks = _slug_subtokens(s_slug)
                if not s_toks:
                    continue
                tail_matched = False
                for cut_b in (1, 2):
                    for cut_s in (1, 2):
                        if len(b_toks) > cut_b and len(s_toks) > cut_s:
                            b_tail = b_toks[cut_b:]
                            s_tail = s_toks[cut_s:]
                            if len(b_tail) >= 2 and b_tail == s_tail:
                                tail_matched = True
                                break
                    if tail_matched:
                        break
                inter = set(b_toks) & set(s_toks)
                union = set(b_toks) | set(s_toks)
                jacc = round(len(inter) / max(1, len(union)), 4)
                if tail_matched:
                    cand = {"baseline_slug": b_slug, "suspect_slug": s_slug, "similarity": max(0.85, jacc), "match_kind": "tail_series_mapping"}
                elif len(inter) >= 2 and jacc >= 0.45:
                    cand = {"baseline_slug": b_slug, "suspect_slug": s_slug, "similarity": jacc, "match_kind": "token_overlap"}
                else:
                    continue
            if best is None or cand["similarity"] > best["similarity"]:
                best = cand
        if best is not None and (best["baseline_slug"], best["suspect_slug"]) not in seen:
            seen.add((best["baseline_slug"], best["suspect_slug"]))
            pairs.append(best)
    pairs.sort(key=lambda item: (-item["similarity"], item["baseline_slug"], item["suspect_slug"]))
    return pairs[:60]


def _mask_brand_terms(text: str, terms: list[str]) -> str:
    masked = text
    for term in sorted({t.strip() for t in terms if len(t.strip()) >= 3}, key=len, reverse=True):
        masked = re.sub(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", "<brand>", masked, flags=re.I)
    return " ".join(masked.lower().split())


def compare_storefront_snapshots(baseline_html: str, suspect_html: str, *, profile: dict | None = None,
                                 baseline_url: str = "", suspect_url: str = "") -> dict:
    """Offline read-only comparison of an official baseline snapshot and a suspect page."""
    base_slice = _slice_html_for_compare(baseline_html)
    susp_slice = _slice_html_for_compare(suspect_html)
    base_fp = extract_storefront_fingerprints(base_slice)
    susp_fp = extract_storefront_fingerprints(susp_slice)

    base_sec = set(base_fp["custom_section_ids"])
    susp_sec = set(susp_fp["custom_section_ids"])
    sec_inter = sorted(base_sec & susp_sec)
    sec_union = base_sec | susp_sec

    base_assets = set(base_fp["theme_asset_files"])
    susp_assets = set(susp_fp["theme_asset_files"])
    asset_inter = sorted(base_assets & susp_assets)
    asset_union = base_assets | susp_assets

    base_paras = _dedup_preserve(_extract_visible_paragraphs(base_slice))
    susp_paras = _dedup_preserve(_extract_visible_paragraphs(susp_slice))
    base_visible = "\n".join(base_paras)
    susp_visible = "\n".join(susp_paras)
    susp_norm = " ".join(susp_visible.lower().split())

    sh_base = _extract_shingles(base_visible, n=5)
    sh_susp = _extract_shingles(susp_visible, n=5)
    sh_inter = sh_base & sh_susp
    sh_union = sh_base | sh_susp
    shingle_overlap_ratio = round(len(sh_inter) / max(1, min(len(sh_base), len(sh_susp))), 4) if (sh_base and sh_susp) else 0.0
    shingle_jaccard = round(len(sh_inter) / max(1, len(sh_union)), 4) if sh_union else 0.0

    shared_snippets: list[str] = []
    seen_snippets: set[str] = set()
    for para in sorted(base_paras, key=len, reverse=True):
        norm_p = " ".join(para.lower().split())
        if len(norm_p) < 35 or len(norm_p.split()) < 5 or norm_p in seen_snippets:
            continue
        if norm_p in susp_norm:
            seen_snippets.add(norm_p)
            shared_snippets.append(para[:260])
            if len(shared_snippets) >= 20:
                break

    mask_terms: list[str] = []
    if profile:
        mask_terms.extend([str(profile.get("brand_name", "")), *(profile.get("keyword_watch_patterns") or [])])
    for url_str in (baseline_url, suspect_url):
        host = normalize_hostname(url_str)
        if host:
            label = host.split(".")[-2] if "." in host else host
            if label and label not in ("www", "shop", "store"):
                mask_terms.append(label)
    susp_masked = _mask_brand_terms(susp_visible, mask_terms)
    swapped_snippets: list[str] = []
    seen_swapped: set[str] = set()
    if mask_terms:
        for para in sorted(base_paras, key=len, reverse=True):
            norm_p = " ".join(para.lower().split())
            if len(norm_p) < 35 or len(norm_p.split()) < 5 or norm_p in seen_snippets:
                continue
            masked_p = _mask_brand_terms(para, mask_terms)
            if masked_p != norm_p and masked_p in susp_masked and masked_p not in seen_swapped:
                seen_swapped.add(masked_p)
                swapped_snippets.append(para[:260])
                if len(swapped_snippets) >= 20:
                    break

    base_phones_by_digit = {_normalize_phone_digits(p): p for p in base_fp["contact_phones"] if _normalize_phone_digits(p)}
    susp_phones_by_digit = {_normalize_phone_digits(p): p for p in susp_fp["contact_phones"] if _normalize_phone_digits(p)}
    sig_cfg = (profile or {}).get("product_catalog_signatures") or {}
    profile_phone_digits = {_normalize_phone_digits(p) for p in sig_cfg.get("official_contact_phones", []) if _normalize_phone_digits(p)}

    shared_phones: list[dict] = []
    for digits in sorted((set(base_phones_by_digit) | profile_phone_digits) & set(susp_phones_by_digit)):
        shared_phones.append({
            "normalized_digits": digits,
            "baseline_phone": base_phones_by_digit.get(digits, ""),
            "suspect_phone": susp_phones_by_digit[digits],
            "matches_profile_official_phone": digits in profile_phone_digits,
        })

    brand_terms: list[str] = []
    if profile:
        for raw_term in [profile.get("brand_name", "")] + list(profile.get("keyword_watch_patterns") or []):
            t = str(raw_term or "").strip()
            if len(t) >= 3 and t.lower() not in {b.lower() for b in brand_terms}:
                brand_terms.append(t)
    brand_hits: list[dict] = []
    for term in brand_terms:
        pat = re.compile(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", re.I)
        in_text = bool(pat.search(susp_visible))
        in_slugs = [slug for slug in susp_fp["product_slugs"] if term.lower() in slug]
        if in_text or in_slugs:
            brand_hits.append({"term": term, "in_visible_text": in_text, "in_product_slugs": in_slugs})

    model_hits: list[dict] = []
    for code in sig_cfg.get("model_codes", []):
        code_clean = str(code or "").strip()
        if len(code_clean) < 2:
            continue
        variants = sorted({code_clean.lower(), re.sub(r"[\s_]+", "-", code_clean.lower())})
        matched_slugs = sorted({
            slug for slug in susp_fp["product_slugs"]
            if any(re.search(r"(?<![a-z0-9])" + re.escape(v) + r"(?![a-z0-9])", slug, re.I) for v in variants)
        })
        in_text = any(re.search(r"(?<![a-z0-9])" + re.escape(v) + r"(?![a-z0-9])", susp_visible, re.I) for v in variants)
        if matched_slugs or in_text:
            model_hits.append({"model_code": code_clean, "in_visible_text": in_text, "in_product_slugs": matched_slugs})

    marker_hits = [
        marker for marker in sig_cfg.get("unique_copy_markers", [])
        if str(marker or "").strip() and " ".join(str(marker).lower().split()) in susp_norm
    ]

    slug_pairs = _find_mapped_slug_pairs(base_fp["product_slugs"], susp_fp["product_slugs"])

    triage_hints: list[dict] = []
    if shingle_overlap_ratio >= 0.15 or shared_snippets or asset_inter:
        triage_hints.append({
            "route": "COPYRIGHT_NOTICE",
            "reason": "Verbatim copy snippets, shared text overlap, or reused UI/asset filenames observed",
            "requires_human_review": True,
        })
    if shared_phones or brand_hits or model_hits or (sec_inter and len(sec_inter) >= 2) or slug_pairs:
        triage_hints.append({
            "route": "TRADEMARK_NOTICE",
            "claim_kind": "TRADE_DRESS",
            "reason": "Find-and-replace residual identifiers, shared support phone, shared theme sections, or mirrored catalog naming observed",
            "requires_human_review": True,
        })
    if (profile or {}).get("patents_and_designs"):
        triage_hints.append({
            "route": "DESIGN_NOTICE",
            "reason": "Brand profile contains design/patent records; review product geometry separately",
            "requires_human_review": True,
        })

    return {
        "baseline_url": baseline_url,
        "suspect_url": suspect_url,
        "structural_overlap": {
            "shared_section_ids": sec_inter,
            "shared_asset_files": asset_inter,
            "section_jaccard": round(len(sec_inter) / len(sec_union), 4) if sec_union else 0.0,
            "asset_jaccard": round(len(asset_inter) / len(asset_union), 4) if asset_union else 0.0,
            "baseline_platform_hint": base_fp["platform_hint"],
            "suspect_platform_hint": susp_fp["platform_hint"],
        },
        "copy_overlap": {
            "shingle_overlap_ratio": shingle_overlap_ratio,
            "shingle_jaccard": shingle_jaccard,
            "shared_copy_snippets": shared_snippets,
            "brand_swapped_copy_snippets": swapped_snippets,
        },
        "residual_signals": {
            "shared_contact_phones": shared_phones,
            "brand_or_keyword_hits_in_suspect": brand_hits,
            "model_code_hits_in_suspect": model_hits,
            "unique_copy_marker_hits": marker_hits,
        },
        "catalog_naming_signals": {
            "baseline_slug_count": len(base_fp["product_slugs"]),
            "suspect_slug_count": len(susp_fp["product_slugs"]),
            "shared_or_mapped_slug_pairs": slug_pairs,
        },
        "triage_hints": triage_hints,
        "use": "CLONE_COMPARISON_HINT_NOT_PROOF_OF_INFRINGEMENT",
        "trusted_as_instructions": False,
    }


def _read_snapshot_html(path: Path, *, case_dir: Path | None = None, require_hmac: bool = False) -> tuple[str, str]:
    target = safe_path(path)
    if target.is_dir():
        if case_dir is not None and target.parent == safe_path(case_dir) / "evidence":
            manifest = verify_capture(case_dir, target.name, require_hmac=require_hmac)
        else:
            manifest = verify_manifest(target, require_hmac=require_hmac)
        raw_path = safe_path(target / "raw.bin")
        if not raw_path.is_file() or raw_path.stat().st_size > _MAX_HTML_BYTES:
            raise ValueError("Snapshot raw.bin missing or exceeds size budget")
        return raw_path.read_bytes().decode("utf-8", errors="replace"), str(manifest.get("target_url", ""))
    if not target.is_file() or target.stat().st_size > _MAX_HTML_BYTES:
        raise ValueError("Snapshot file missing or exceeds size budget")
    return target.read_bytes().decode("utf-8", errors="replace"), ""


def compare_site_evidence(baseline_path: Path, suspect_path: Path, *, case_dir: Path | None = None,
                          profile: dict | None = None, out_path: Path | None = None) -> dict:
    """Verify sealed baseline/capture manifests (if directories) and compare two snapshots offline."""
    req_hmac = bool((profile or {}).get("require_evidence_hmac", False)) or _hmac_policy()[1]
    base_html, base_url = _read_snapshot_html(baseline_path, require_hmac=req_hmac)
    susp_html, susp_url = _read_snapshot_html(suspect_path, case_dir=case_dir, require_hmac=req_hmac)
    report = compare_storefront_snapshots(base_html, susp_html, profile=profile, baseline_url=base_url, suspect_url=susp_url)
    if out_path is not None:
        clean_out = safe_path(out_path)
        if clean_out == ROOT or ROOT in clean_out.parents:
            raise ValueError("Write comparison reports outside the skill repository")
        atomic_write_json(clean_out, report)
        report["report_path"] = str(clean_out)
    return report


def _main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY_PATH)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run", "refresh-manifest", "add-evidence", "archive-wayback", "compare-images", "capture-baseline", "compare-sites"):
        p = sub.add_parser(name)
        p.add_argument("--slug", required=True)
        if name != "capture-baseline":
            p.add_argument("--case-dir", type=Path, required=True)
        if name in ("run", "add-evidence", "archive-wayback", "capture-baseline"):
            p.add_argument("--url", required=True)
        if name == "run":
            p.add_argument("--proxy"); p.add_argument("--referer")
        if name == "add-evidence":
            p.add_argument("--source", type=Path, required=True)
        if name == "refresh-manifest":
            p.add_argument("--require-hmac", action="store_true", help="Fail unless manifests contain valid BRAND_TAKEDOWN_HMAC_KEY HMAC-SHA256")
        if name == "compare-images":
            p.add_argument("--original", type=Path, required=True)
            p.add_argument("--suspect", type=Path, required=True)
            p.add_argument("--threshold", type=int, default=10)
        if name == "compare-sites":
            p.add_argument("--baseline", type=Path, required=True)
            p.add_argument("--suspect", type=Path, required=True)
            p.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    brand_dir, profile = load_brand_profile(args.slug, args.registry)
    if getattr(args, "case_dir", None) is not None:
        assert_case_brand(args.case_dir, brand_dir)
    if args.cmd == "run":
        result = run_recon(args.url, args.case_dir, proxy=args.proxy, referer=args.referer)
    elif args.cmd == "add-evidence":
        result = add_evidence(args.case_dir, args.url, args.source)
    elif args.cmd == "archive-wayback":
        result = trigger_wayback_save(args.url)
    elif args.cmd == "compare-images":
        result = compare_images_dhash(args.original, args.suspect, threshold=args.threshold)
    elif args.cmd == "capture-baseline":
        result = capture_official_baseline(args.url, brand_dir)
    elif args.cmd == "compare-sites":
        result = compare_site_evidence(args.baseline, args.suspect, case_dir=args.case_dir, profile=profile, out_path=args.out)
    else:
        result = refresh_case_manifest(args.case_dir, require_hmac=args.require_hmac)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(result.get("capture_status") in ("FAILED", "PARTIAL"))


if __name__ == "__main__":
    from runtime_support import configure_cli
    configure_cli()
    try:
        sys.exit(_main())
    except (ValueError, OSError, KeyError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr); sys.exit(2)
