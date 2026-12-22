import copy
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from common import Fixture, br, cm, recon
import ct_radar as ct
from safe_http import FetchResult


class TestRecon(Fixture):
    def test_cross_target_recon_rejected_without_network(self):
        with patch.object(recon, "fetch") as fetch, self.assertRaises(ValueError):
            recon.run_recon("https://unrelated.example/", self.case)
        fetch.assert_not_called()

    def test_empty_or_failed_fetch_does_not_lock(self):
        with patch.object(recon, "query_direct_dns", return_value={"A": [], "AAAA": []}), patch.object(recon, "query_rdap", return_value={"ok": False}), patch.object(recon, "fetch", side_effect=OSError("offline")):
            report = recon.run_recon("https://suspect.example/product", self.case)
        self.assertEqual(report["capture_status"], "FAILED")
        self.assertEqual(cm.load_case(self.case)["status"], "DISCOVERED")
        self.assertTrue(recon.refresh_case_manifest(self.case)["verified"])

    def test_empty_success_not_usable_evidence(self):
        self.assertEqual(self.capture(b"")["capture_status"], "PARTIAL")
        self.assertEqual(cm.load_case(self.case)["status"], "DISCOVERED")

    def test_raw_non_utf8_preserved(self):
        raw = b"\xff\xfe\x00\x80"; report = self.capture(raw)
        self.assertEqual((self.case / "evidence" / report["capture_id"] / "raw.bin").read_bytes(), raw)

    def test_repeated_capture_preserves_original(self):
        first = self.capture(b"first"); second = self.capture(b"second")
        self.assertNotEqual(first["capture_id"], second["capture_id"])
        self.assertEqual((self.case / "evidence" / first["capture_id"] / "raw.bin").read_bytes(), b"first")
        self.assertEqual(len(cm.load_case(self.case)["captures"]), 2)

    def test_tampering_cannot_be_resealed(self):
        report = self.capture(); directory = self.case / "evidence" / report["capture_id"]
        original = (directory / "evidence-manifest.json").read_bytes()
        (directory / "raw.bin").write_bytes(b"tampered")
        with self.assertRaises(ValueError): recon.refresh_case_manifest(self.case)
        self.assertEqual((directory / "evidence-manifest.json").read_bytes(), original)

    def test_manifest_itself_is_bound_to_case(self):
        report = self.capture(); p = self.case / "evidence" / report["capture_id"] / "evidence-manifest.json"
        p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
        with self.assertRaises(ValueError): recon.verify_capture(self.case, report["capture_id"])

    def test_nested_evidence_included(self):
        directory = self.root / "capture"; (directory / "screenshots").mkdir(parents=True)
        (directory / "screenshots" / "page.png").write_bytes(b"image")
        result = recon.build_evidence_manifest(directory, "https://suspect.example/", [], False)
        self.assertEqual(result["files"][0]["filename"], "screenshots/page.png")

    def test_external_symlink_rejected(self):
        directory = self.root / "capture"; directory.mkdir()
        outside = self.root / "secret.txt"; outside.write_text("test", encoding="utf-8")
        (directory / "linked.txt").symlink_to(outside)
        with self.assertRaises(ValueError): recon.build_evidence_manifest(directory, "https://suspect.example/", [], False)

    def test_capture_metadata_hashed(self):
        report = self.capture(); manifest = recon.verify_capture(self.case, report["capture_id"])
        self.assertIn("recon-report.json", [f["filename"] for f in manifest["files"]])

    def test_refresh_preserves_original_time(self):
        report = self.capture(); first = recon.verify_capture(self.case, report["capture_id"])
        result = recon.refresh_case_manifest(self.case)
        self.assertEqual(result["captures"][0]["captured_at_utc"], first["captured_at_utc"])

    def test_no_stale_platform_files_shared(self):
        one = self.capture(b"cdn.shopify.com"); two = self.capture(b"custom site")
        self.assertEqual(one["fingerprints"]["platform_hint"], "shopify")
        self.assertEqual(two["fingerprints"]["platform_hint"], "unknown")

    def test_fingerprints_are_untrusted_leads(self):
        result = recon.extract_storefront_fingerprints("Stripe('pk_live_abcdefghijklmnopqrst'); G-12345678")
        self.assertEqual(result["confidence"], "UNVERIFIED_PAGE_CONTROLLED_LEADS")
        self.assertEqual(len(result["stripe_publishable_keys"]), 1)

    def test_dns_failure_not_authoritative_negative(self):
        with patch.object(recon, "resolve_addresses", side_effect=OSError("timeout")):
            result = recon.query_direct_dns("suspect.example")
        self.assertFalse(result["dns_query_ok"]); self.assertFalse(result["negative_result_verified"])

    def test_rdap_bootstrap_success(self):
        bootstrap = FetchResult("https://data.iana.org/rdap/dns.json", 200, {}, json.dumps({"services": [[["example"], ["https://rdap.provider.example/"]]]}).encode(), "93.184.216.34", ())
        response = FetchResult("https://rdap.provider.example/domain/suspect.example", 200, {}, b'{"objectClassName":"domain","ldhName":"suspect.example"}', "93.184.216.34", ())
        with patch.object(recon, "fetch", side_effect=[bootstrap, response]):
            self.assertTrue(recon.query_rdap("suspect.example")["ok"])

    def test_rdap_failure_explicit(self):
        with patch.object(recon, "fetch", side_effect=OSError("offline")):
            result = recon.query_rdap("suspect.example")
        self.assertFalse(result["ok"]); self.assertTrue(result["manual_lookup_required"])

    def test_wayback_no_false_success(self):
        with self.assertRaises(ValueError): recon.trigger_wayback_save("https://suspect.example/", [])

    def test_user_evidence_appends(self):
        original = self.capture(); source = self.root / "reviewed-image.png"; source.write_bytes(b"image")
        recon.add_evidence(self.case, "https://suspect.example/product", source)
        self.assertEqual(len(cm.load_case(self.case)["captures"]), 2)
        recon.verify_capture(self.case, original["capture_id"])


    def test_reserved_user_evidence_names_rejected(self):
        for name in ("evidence-manifest.json", ".evidence.lock", "recon-report.json", "headers.json"):
            source = self.root / name; source.write_text("synthetic", encoding="utf-8")
            with self.subTest(name=name), self.assertRaises(ValueError):
                recon.add_evidence(self.case, "https://suspect.example/product", source)

    def test_empty_user_evidence_rejected(self):
        source = self.root / "empty.txt"; source.write_bytes(b"")
        with self.assertRaises(ValueError): recon.add_evidence(self.case, "https://suspect.example/product", source)

    def test_malformed_rdap_shape_reports_error(self):
        result = FetchResult("https://data.iana.org/rdap/dns.json", 200, {}, b'{"services":null}', "93.184.216.34", ())
        with patch.object(recon, "fetch", return_value=result):
            self.assertFalse(recon.query_rdap("suspect.example")["ok"])

    def test_domain_rdap_candidates_handles_subdomains_and_second_level_tlds(self):
        self.assertEqual(recon.domain_rdap_candidates("pay.bad.example"), ["pay.bad.example", "bad.example"])
        self.assertEqual(recon.domain_rdap_candidates("pay.evil.co.uk"), ["pay.evil.co.uk", "evil.co.uk"])

    def test_rdap_subdomain_falls_back_to_parent_and_summarizes(self):
        bootstrap = FetchResult("https://data.iana.org/rdap/dns.json", 200, {},
                                json.dumps({"services": [[["example"], ["https://rdap.provider.example/"]]]}).encode(), "93.184.216.34", ())
        not_found = FetchResult("https://rdap.provider.example/domain/shop.suspect.example", 404, {}, b"{}", "93.184.216.34", ())
        rdap_doc = {
            "objectClassName": "domain",
            "ldhName": "suspect.example",
            "status": ["client hold"],
            "events": [{"eventAction": "registration", "eventDate": "2026-01-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "NS1.PROVIDER.EXAMPLE"}],
            "entities": [{
                "roles": ["registrar"],
                "publicIds": [{"type": "IANA Registrar ID", "identifier": "9999"}],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
                "entities": [{
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [
                        ["email", {}, "text", "mailto:abuse@registrar.example"],
                        ["tel", {}, "text", "tel:+1.5550100"],
                    ]],
                }],
            }],
        }
        ok_resp = FetchResult("https://rdap.provider.example/domain/suspect.example", 200, {}, json.dumps(rdap_doc).encode(), "93.184.216.34", ())
        with patch.object(recon, "fetch", side_effect=[bootstrap, not_found, ok_resp]):
            res = recon.query_rdap("shop.suspect.example")
        self.assertTrue(res["ok"])
        self.assertEqual(res["requested_host"], "shop.suspect.example")
        self.assertEqual(res["queried_domain"], "suspect.example")
        self.assertEqual(res["summary"]["registrar"], "Example Registrar Inc.")
        self.assertEqual(res["summary"]["registrar_iana_id"], "9999")
        self.assertEqual(res["summary"]["abuse_emails"], ["abuse@registrar.example"])
        self.assertEqual(res["summary"]["abuse_phones"], ["+1.5550100"])
        self.assertEqual(res["summary"]["name_servers"], ["ns1.provider.example"])
        self.assertEqual(res["summary"]["status_codes"], ["clienthold"])

    def test_ip_rdap_with_cymru_doh_asn_fallback(self):
        v4_bootstrap = FetchResult(
            "https://data.iana.org/rdap/ipv4.json", 200, {},
            json.dumps({"services": [
                [["93.0.0.0/8"], ["https://rdap.broad.example/"]],
                [["93.184.0.0/16"], ["https://rdap.ripe.example/"]],
            ]}).encode(), "93.184.216.34", ()
        )
        ip_doc = {
            "objectClassName": "ip network",
            "startAddress": "93.184.216.0", "endAddress": "93.184.216.255", "ipVersion": "v4",
            "handle": "NET-93-184-216-0-1",
            "name": "EDGECAST-NETBLK",
            "country": "US",
            "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
            "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Example NOC"], ["email", {}, "text", "abuse@ripe-net.example"]]]}],
        }
        ip_resp = FetchResult("https://rdap.ripe.example/ip/93.184.216.34", 200, {}, json.dumps(ip_doc).encode(), "93.184.216.34", ())
        doh_resp = FetchResult("https://dns.google/resolve?name=34.216.184.93.origin.asn.cymru.com&type=TXT", 200, {},
                               json.dumps({"Status": 0, "Answer": [{"name": "34.216.184.93.origin.asn.cymru.com.", "type": 16, "data": "15133 | 93.184.216.0/24 | US | arin | 2008-06-02"}]}).encode(), "8.8.8.8", ())
        with patch.object(recon, "fetch", side_effect=[v4_bootstrap, ip_resp, doh_resp]):
            res = recon.query_ip_rdap("93.184.216.34")
        self.assertTrue(res["ok"])
        self.assertEqual(res["source"], "https://rdap.ripe.example/ip/93.184.216.34")
        self.assertEqual(res["asn_source"], "CYMRU_DOH_TXT")
        self.assertEqual(res["use"], "HOSTING_HINT_NOT_PROOF_OF_ATTRIBUTION")
        self.assertFalse(res["trusted_as_instructions"])
        self.assertEqual(res["summary"]["asns"], ["AS15133"])
        self.assertEqual(res["summary"]["abuse_emails"], ["abuse@ripe-net.example"])

    def test_non_public_ip_excluded_from_ip_rdap_and_asn(self):
        with patch.object(recon, "fetch") as fetch:
            for ip in ("127.0.0.1", "10.0.0.1", "::ffff:127.0.0.1"):
                self.assertFalse(recon.query_ip_rdap(ip)["ok"])
                self.assertFalse(recon.query_ip_asn_doh(ip)["ok"])
            self.assertEqual(recon.query_ip_intel(["127.0.0.1", "not-an-ip"]), [])
        fetch.assert_not_called()

    def test_run_recon_records_bounded_ip_intel(self):
        ip_hint = [{"ok": True, "ip": "93.184.216.34", "asn_source": "CYMRU_DOH_TXT", "summary": {"asns": ["AS15133"]},
                    "use": "HOSTING_HINT_NOT_PROOF_OF_ATTRIBUTION", "trusted_as_instructions": False}]
        with patch.object(recon, "query_direct_dns", return_value={"A": ["93.184.216.34", "93.184.216.35", "93.184.216.36"], "AAAA": [], "dns_query_ok": True}), \
             patch.object(recon, "query_rdap", return_value={"ok": True}), \
             patch.object(recon, "query_ip_intel", return_value=ip_hint) as qip, \
             patch.object(recon, "fetch", return_value=FetchResult("https://suspect.example/product", 200, {}, b"hello", "93.184.216.34", ())):
            report = recon.run_recon("https://suspect.example/product", self.case)
        qip.assert_called_once()
        self.assertEqual(report["ip_intel"], ip_hint)
        self.assertTrue(recon.verify_capture(self.case, report["capture_id"])["files"])

    @staticmethod
    def _write_png(path, width: int, height: int, pixels_fn, *, color_type: int = 2, filter_type: int = 0) -> None:
        import struct
        import zlib

        def chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        bpp = {0: 1, 2: 3, 6: 4}[color_type]
        raw_rows = bytearray()
        for y in range(height):
            row = bytearray()
            for x in range(width):
                r, g, b = pixels_fn(x, y, width, height)
                if color_type == 0:
                    row.append((r + g + b) // 3)
                elif color_type == 2:
                    row.extend((r, g, b))
                else:
                    row.extend((r, g, b, 255))
            raw_rows.append(filter_type)
            if filter_type == 0:
                raw_rows.extend(row)
            elif filter_type == 1:
                for i, val in enumerate(row):
                    left = row[i - bpp] if i >= bpp else 0
                    raw_rows.append((val - left) & 0xFF)
            else:
                raise ValueError(filter_type)
        ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
        blob = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw_rows))) + chunk(b"IEND", b"")
        path.write_bytes(blob)

    @staticmethod
    def _write_bmp24(path, width: int, height: int, pixels_fn) -> None:
        import struct

        stride = ((width * 3 + 3) // 4) * 4
        pad = stride - width * 3
        rows = bytearray()
        for y in range(height - 1, -1, -1):
            for x in range(width):
                r, g, b = pixels_fn(x, y, width, height)
                rows.extend((b, g, r))
            rows.extend(b"\x00" * pad)
        file_hdr = b"BM" + struct.pack("<IHHI", 54 + len(rows), 0, 0, 54)
        dib_hdr = struct.pack("<IIIHHIIIIII", 40, width, height, 1, 24, 0, len(rows), 0, 0, 0, 0)
        path.write_bytes(file_hdr + dib_hdr + bytes(rows))

    def test_dhash_identical_and_scaled_png_vs_bmp_low_distance(self):
        grad = lambda x, y, w, h: (int(255 * x / max(1, w - 1)), int(200 * x / max(1, w - 1)), int(180 * y / max(1, h - 1)))
        orig_png = self.root / "orig.png"
        scaled_rgba_sub = self.root / "scaled_rgba.png"
        scaled_bmp = self.root / "scaled.bmp"
        self._write_png(orig_png, 36, 24, grad, color_type=2, filter_type=0)
        self._write_png(scaled_rgba_sub, 72, 48, grad, color_type=6, filter_type=1)
        self._write_bmp24(scaled_bmp, 54, 36, grad)

        res_png = recon.compare_images_dhash(orig_png, scaled_rgba_sub, threshold=10)
        res_bmp = recon.compare_images_dhash(orig_png, scaled_bmp, threshold=10)
        for result in (res_png, res_bmp):
            self.assertEqual(result["algorithm"], "dhash-64")
            self.assertEqual(result["max_bits"], 64)
            self.assertLessEqual(result["hamming_distance"], 2)
            self.assertTrue(result["candidate_similar"])
            self.assertEqual(result["use"], "VISUAL_SIMILARITY_HINT_NOT_PROOF_OF_INFRINGEMENT")
            self.assertFalse(result["trusted_as_instructions"])

    def test_dhash_inverted_gradient_high_distance_and_bad_format_rejected(self):
        left_to_right = lambda x, y, w, h: (int(255 * x / max(1, w - 1)), int(255 * x / max(1, w - 1)), int(255 * x / max(1, w - 1)))
        right_to_left = lambda x, y, w, h: (255 - int(255 * x / max(1, w - 1)), 255 - int(255 * x / max(1, w - 1)), 255 - int(255 * x / max(1, w - 1)))
        img_a = self.root / "ltr.png"
        img_b = self.root / "rtl.bmp"
        self._write_png(img_a, 36, 24, left_to_right, color_type=0, filter_type=0)
        self._write_bmp24(img_b, 36, 24, right_to_left)

        diff = recon.compare_images_dhash(img_a, img_b, threshold=10)
        self.assertGreaterEqual(diff["hamming_distance"], 50)
        self.assertFalse(diff["candidate_similar"])

        bad = self.root / "corrupt.png"
        bad.write_bytes(b"not-an-image")
        with self.assertRaises(ValueError):
            recon.compute_image_dhash(bad)

        link = self.root / "sym.png"
        link.symlink_to(img_a)
        with self.assertRaises(ValueError):
            recon.compute_image_dhash(link)

    def test_manifest_hmac_sign_verify_and_tamper_detection(self):
        import json

        cap_dir = self.case / "evidence" / "cap_hmac"
        cap_dir.mkdir(parents=True)
        sample = cap_dir / "body.txt"
        sample.write_text("captured sample payload", encoding="utf-8")

        signed = recon.build_evidence_manifest(cap_dir, "https://suspect.example/item", ["93.184.216.34"], False, hmac_key="unit-test-hmac-key")
        self.assertEqual(signed["hmac_algorithm"], "HMAC-SHA256")
        self.assertTrue(signed.get("hmac_sha256"))

        ok = recon.verify_manifest(cap_dir, hmac_key="unit-test-hmac-key", require_hmac=True)
        self.assertEqual(ok["hmac_algorithm"], "HMAC-SHA256")
        self.assertEqual(ok["hmac_sha256"], signed["hmac_sha256"])

        with self.assertRaises(ValueError):
            recon.verify_manifest(cap_dir, hmac_key="wrong-key")
        with self.assertRaises(ValueError):
            recon.verify_manifest(cap_dir, hmac_key="")

        manifest_path = cap_dir / "evidence-manifest.json"
        tampered = json.loads(manifest_path.read_text(encoding="utf-8"))
        tampered["target_url"] = "https://other.example/tampered"
        manifest_path.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            recon.verify_manifest(cap_dir, hmac_key="unit-test-hmac-key")

        unsigned_dir = self.case / "evidence" / "cap_unsigned"
        unsigned_dir.mkdir(parents=True)
        (unsigned_dir / "body.txt").write_text("unsigned payload", encoding="utf-8")
        unsigned = recon.build_evidence_manifest(unsigned_dir, "https://suspect.example/unsigned", [], False, hmac_key="")
        self.assertNotIn("hmac_sha256", unsigned)
        unsigned_verified = recon.verify_manifest(unsigned_dir, hmac_key="", require_hmac=False)
        self.assertNotIn("hmac_sha256", unsigned_verified)
        with self.assertRaises(ValueError):
            recon.verify_manifest(unsigned_dir, hmac_key="", require_hmac=True)

    def test_storefront_fingerprints_extracts_sections_assets_slugs_and_phones(self):
        html = """<!doctype html><html><head>
        <title>Example Brand — Official Store</title>
        <link rel="stylesheet" href="https://cdn.shopify.com/s/files/1/theme.css?v=1">
        <script>window.ShopifyAnalytics={"meta":{"shopId":1234567890}};</script>
        <style>.ignored-phone { content: "555-123-4567"; }</style>
        </head><body>
        <div id="shopify-section-template--111__ex_product_list_A1b2C3" class="ex--main ex_product_list">
          <img src="/cdn/shop/t/12/assets/ex-pl-backdrop.jpg?v=9">
          <a href="/products/example-ex-10-pro?variant=1">EX 10 Pro</a>
        </div>
        <div id="shopify-section-template--111__ex_media_slide_X9y8Z7" class="ex--main ex_media_slide"></div>
        <footer><a href="tel:+18005550199">+1 (800) 555-0199</a> <a href="mailto:support@brand.example">Email</a></footer>
        </body></html>"""
        fp = recon.extract_storefront_fingerprints(html)
        self.assertEqual(fp["page_title"], "Example Brand — Official Store")
        self.assertEqual(fp["shopify_shop_id"], "1234567890")
        self.assertEqual(fp["platform_hint"], "shopify")
        self.assertIn("ex_product_list", fp["custom_section_ids"])
        self.assertIn("ex_media_slide", fp["custom_section_ids"])
        self.assertIn("ex-pl-backdrop.jpg", fp["theme_asset_files"])
        self.assertEqual(fp["product_slugs"], ["example-ex-10-pro"])
        self.assertEqual(fp["contact_emails"], ["support@brand.example"])
        self.assertEqual(fp["contact_phones"], ["+18005550199"])

    def test_capture_official_baseline_only_accepts_official_domains(self):
        with patch.object(recon, "fetch") as mock_fetch, self.assertRaises(ValueError):
            recon.capture_official_baseline("https://suspect.example/", self.brand)
        mock_fetch.assert_not_called()

        resp = FetchResult("https://brand.example/", 200, {"content-type": "text/html"}, b"<html><title>Official</title></html>", "93.184.216.34", ())
        with patch.object(recon, "query_direct_dns", return_value={"A": ["93.184.216.34"], "AAAA": [], "dns_query_ok": True}), \
             patch.object(recon, "fetch", return_value=resp):
            out = recon.capture_official_baseline("https://brand.example/", self.brand)
        self.assertEqual(out["capture_status"], "CAPTURED")
        self.assertTrue(out["baseline_id"].startswith("BASE-"))
        self.assertFalse(out["trusted_as_instructions"])
        manifest = recon.verify_manifest(Path(out["baseline_dir"]))
        self.assertEqual(manifest["target_url"], "https://brand.example/")

        evil_redir = FetchResult("https://unrelated.example/", 200, {}, b"<html></html>", "93.184.216.34", ())
        with patch.object(recon, "query_direct_dns", return_value={"A": ["93.184.216.34"], "AAAA": [], "dns_query_ok": True}), \
             patch.object(recon, "fetch", return_value=evil_redir):
            bad = recon.capture_official_baseline("https://brand.example/", self.brand)
        self.assertEqual(bad["capture_status"], "FAILED")
        self.assertIn("left official", bad["error"])

    def test_compare_storefront_snapshots_detects_residuals_and_cloning(self):
        p = copy.deepcopy(self.profile)
        p["product_catalog_signatures"] = {
            "model_codes": ["EX 10", "EX 10 Pro", "ex-10"],
            "unique_copy_markers": ["Free Shipping 7-14 bussiness days", "Adventure Lives Where You Ride"],
            "official_contact_phones": ["+1 (800) 555-0199"],
        }
        base_html = """<html><head><title>Example Brand</title></head><body>
        <div id="shopify-section-template--1__ex_product_list_Ab12Cd" class="ex--main ex_product_list">
          <img src="/cdn/shop/t/10/assets/shared-decor.png?v=1">
          <a href="/products/example-ex-10-pro">EX 10 Pro</a>
          <a href="/products/example-ex-10-battery-charger">Charger</a>
          <p>Adventure Lives Where You Ride with smooth suspension and confident off-road control across rugged trails.</p>
        </div>
        <div id="shopify-section-template--1__ex_media_slide_Ef34Gh"></div>
        <footer><p>Free Shipping 7-14 bussiness days</p><a href="tel:+18005550199">+1 (800) 555-0199</a></footer>
        </body></html>"""
        susp_html = """<html><head><title>Clone Brand</title></head><body>
        <div id="shopify-section-template--2__ex_product_list_Xy98Zw" class="ex--main ex_product_list">
          <img src="/cdn/shop/t/22/assets/shared-decor.png?v=5">
          <a href="/products/clone-cl-10-pro">CL 10 Pro</a>
          <a href="/products/clone-ex-10-battery-charger">Charger</a>
          <p>Adventure Lives Where You Ride with smooth suspension and confident off-road control across rugged trails.</p>
        </div>
        <div id="shopify-section-template--2__ex_media_slide_Mn76Pq"></div>
        <footer><p>Free Shipping 7-14 bussiness days</p><span>Call +1 (800) 555-0199</span></footer>
        </body></html>"""

        cmp_report = recon.compare_storefront_snapshots(base_html, susp_html, profile=p, baseline_url="https://brand.example/", suspect_url="https://suspect.example/")
        self.assertEqual(cmp_report["use"], "CLONE_COMPARISON_HINT_NOT_PROOF_OF_INFRINGEMENT")
        self.assertFalse(cmp_report["trusted_as_instructions"])
        self.assertIn("ex_product_list", cmp_report["structural_overlap"]["shared_section_ids"])
        self.assertIn("shared-decor.png", cmp_report["structural_overlap"]["shared_asset_files"])
        self.assertGreaterEqual(cmp_report["copy_overlap"]["shingle_overlap_ratio"], 0.7)
        self.assertTrue(cmp_report["copy_overlap"]["shared_copy_snippets"])
        self.assertEqual(cmp_report["residual_signals"]["shared_contact_phones"][0]["normalized_digits"], "8005550199")
        self.assertTrue(cmp_report["residual_signals"]["shared_contact_phones"][0]["matches_profile_official_phone"])
        self.assertEqual(cmp_report["residual_signals"]["model_code_hits_in_suspect"][0]["in_product_slugs"], ["clone-ex-10-battery-charger"])
        self.assertEqual(len(cmp_report["residual_signals"]["unique_copy_marker_hits"]), 2)
        mapped = {(x["baseline_slug"], x["suspect_slug"]) for x in cmp_report["catalog_naming_signals"]["shared_or_mapped_slug_pairs"]}
        self.assertIn(("example-ex-10-pro", "clone-cl-10-pro"), mapped)
        self.assertIn(("example-ex-10-battery-charger", "clone-ex-10-battery-charger"), mapped)

        base_dir = self.root / "base_snap"
        base_dir.mkdir()
        (base_dir / "raw.bin").write_text(base_html, encoding="utf-8")
        recon.build_evidence_manifest(base_dir, "https://brand.example/", [], False)
        cap = self.capture(susp_html.encode("utf-8"))
        cap_dir = self.case / "evidence" / cap["capture_id"]
        file_report = recon.compare_site_evidence(base_dir, cap_dir, case_dir=self.case, profile=p)
        self.assertEqual(file_report["baseline_url"], "https://brand.example/")

        (cap_dir / "raw.bin").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            recon.compare_site_evidence(base_dir, cap_dir, case_dir=self.case, profile=p)

    def test_rdap_subdomain_ssl_error_falls_back_to_parent_domain(self):
        import ssl

        bootstrap = FetchResult("https://data.iana.org/rdap/dns.json", 200, {},
                                json.dumps({"services": [[["example"], ["https://rdap.provider.example/"]]]}).encode(), "93.184.216.34", ())
        rdap_doc = {
            "objectClassName": "domain",
            "ldhName": "suspect.example",
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}],
        }
        ok_resp = FetchResult("https://rdap.provider.example/domain/suspect.example", 200, {}, json.dumps(rdap_doc).encode(), "93.184.216.34", ())
        with patch.object(recon, "fetch", side_effect=[bootstrap, ssl.SSLError("record layer failure"), ok_resp]):
            res = recon.query_rdap("www.suspect.example")
        self.assertTrue(res["ok"])
        self.assertEqual(res["queried_domain"], "suspect.example")
        self.assertEqual(res["summary"]["registrar"], "Example Registrar")

    def test_fingerprints_ignore_g_recaptcha_unescape_title_and_detect_brand_swapped_copy(self):
        html_a = """<html><head><title>Alpha &amp; Ride</title></head><body>
        <div id="shopify-section-template--123__hero_main_Ab12Cd" class="g-recaptcha"></div>
        <div id="shopify-section-1780540472e2d99420"></div>
        <p>Alpha delivers responsive off-road torque and quiet control across rugged backcountry trails.</p>
        </body></html>"""
        html_b = """<html><head><title>Beta &amp; Ride</title></head><body>
        <div id="shopify-section-template--template--456--hero_main_Ef34Gh" class="g-recaptcha"></div>
        <p>Beta delivers responsive off-road torque and quiet control across rugged backcountry trails.</p>
        </body></html>"""
        fp_a = recon.extract_storefront_fingerprints(html_a)
        self.assertEqual(fp_a["page_title"], "Alpha & Ride")
        self.assertEqual(fp_a["ga_ids"], [])
        self.assertEqual(fp_a["custom_section_ids"], ["hero_main"])

        p = copy.deepcopy(self.profile)
        p["brand_name"] = "Alpha"
        p["keyword_watch_patterns"] = ["alpha"]
        cmp_res = recon.compare_storefront_snapshots(
            html_a, html_b, profile=p, baseline_url="https://alpha.example/", suspect_url="https://beta.example/"
        )
        self.assertTrue(cmp_res["copy_overlap"]["brand_swapped_copy_snippets"])
        self.assertIn("Alpha delivers", cmp_res["copy_overlap"]["brand_swapped_copy_snippets"][0])


class TestRadar(Fixture):
    def test_failure_not_successful_empty_scan(self):
        with patch.object(ct, "_fetch_crt_json", side_effect=ValueError("bad JSON")):
            result = ct.run_radar_scan(self.brand, self.profile)
        self.assertEqual(result["status"], "FAILED"); self.assertTrue(result["errors"])

    def test_pending_survives_second_scan(self):
        with patch.object(ct, "_fetch_crt_json", return_value=[{"name_value": "examplebrand-suspect.example"}]):
            first = ct.run_radar_scan(self.brand, self.profile); second = ct.run_radar_scan(self.brand, self.profile)
        self.assertEqual(first["pending_domains"], second["pending_domains"])
        self.assertEqual(second["pending_count"], 1)

    def test_triage_is_explicit(self):
        with patch.object(ct, "_fetch_crt_json", return_value=[{"name_value": "examplebrand-suspect.example"}]):
            ct.run_radar_scan(self.brand, self.profile)
            ct.triage(self.brand, "examplebrand-suspect.example", "REJECTED", "Human Reviewer", "Independent review found unrelated use")
            self.assertEqual(ct.run_radar_scan(self.brand, self.profile)["pending_count"], 0)

    def test_corrupt_seen_state_not_reset(self):
        path = self.brand / "radar_seen.json"; path.write_text("{", encoding="utf-8")
        with patch.object(ct, "_fetch_crt_json", return_value=[]), self.assertRaises(ValueError): ct.run_radar_scan(self.brand, self.profile)
        self.assertEqual(path.read_text(encoding="utf-8"), "{")

    def test_wildcard_allowlist_dedup(self):
        result = ct.extract_candidate_domains_from_crt([{"name_value": "*.bad.example\nbad.example\nshop.brand.example"}], ["brand.example"], set())
        self.assertEqual(result, ["bad.example"])

    def test_cross_brand_profile_rejected(self):
        p = copy.deepcopy(self.profile); p["brand_id"] = "another"
        with self.assertRaises(ValueError): ct.run_radar_scan(self.brand, p)

    def test_generate_lookalike_domains_covers_mutations_and_respects_allowlist(self):
        variants = ct.generate_lookalike_domains(
            ["brand.example"], ["brand.example", "brand-shop.example"], max_variants=80
        )
        domains = {item["domain"]: item["mutation_kind"] for item in variants}
        self.assertIn("rand.example", domains)  # omission
        self.assertIn("barnd.example", domains)  # transposition
        self.assertIn("bbrand.example", domains)  # repetition
        self.assertIn("b-rand.example", domains)  # hyphenation
        self.assertIn("br4nd.example", domains)  # homoglyph_ascii
        self.assertIn("official-brand.example", domains)  # combosquatting
        self.assertNotIn("brand.example", domains)
        self.assertNotIn("brand-shop.example", domains)

    def test_probe_domain_dns_signals_captures_mx_only_and_ignores_private_ips(self):
        a_resp = FetchResult("https://dns.google/resolve?name=bad.example&type=A", 200, {},
                             json.dumps({"Status": 0, "Answer": [{"name": "bad.example.", "type": 1, "data": "127.0.0.1"}]}).encode(), "8.8.8.8", ())
        mx_resp = FetchResult("https://dns.google/resolve?name=bad.example&type=MX", 200, {},
                              json.dumps({"Status": 0, "Answer": [{"name": "bad.example.", "type": 15, "data": "10 mx.bad.example."}]}).encode(), "8.8.8.8", ())
        with patch.object(ct, "fetch", side_effect=[a_resp, mx_resp]):
            res = ct.probe_domain_dns_signals("bad.example")
        self.assertEqual(res["a_records"], [])
        self.assertEqual(res["mx_records"], ["mx.bad.example"])
        self.assertTrue(res["live_dns"])
        self.assertFalse(res["authoritative"])

    def test_lookalike_scan_persists_live_candidates_and_preserves_triage(self):
        def fake_probe(domain):
            if domain == "br4nd.example":
                return {"domain": domain, "a_records": [], "mx_records": ["mx.br4nd.example"],
                        "live_dns": True, "errors": [], "authoritative": False, "use": "UNVERIFIED_DNS_LEAD"}
            return {"domain": domain, "a_records": [], "mx_records": [], "live_dns": False,
                    "errors": [], "authoritative": False, "use": "UNVERIFIED_DNS_LEAD"}

        with patch.object(ct, "_fetch_crt_json", return_value=[]), patch.object(ct, "probe_domain_dns_signals", side_effect=fake_probe):
            res = ct.run_radar_scan(self.brand, self.profile, include_lookalikes=True, lookalike_limit=40)
            self.assertEqual(res["status"], "OK")
            self.assertEqual(res["pending_domains"], ["br4nd.example"])
            self.assertEqual(res["lookalike_summary"]["live_count"], 1)
            ct.triage(self.brand, "br4nd.example", "REJECTED", "Human Reviewer", "Unrelated third-party mail host")
            res2 = ct.run_radar_scan(self.brand, self.profile, include_lookalikes=True, lookalike_limit=40)
            self.assertEqual(res2["pending_count"], 0)
