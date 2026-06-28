# GitHub Security Advisory: Uploady — Path Traversal Arbitrary File Write, Stored XSS, CSRF

---

## Advisory Information

| Field | Value |
|-------|-------|
| **Severity** | Critical / High |
| **CWE** | CWE-22 (Path Traversal) / CWE-79 (Stored XSS) / CWE-352 (CSRF) |
| **CVSS v3.1** | 9.0 (Path Traversal File Write) / 8.0 (Stored XSS) / 7.5 (Unauth File Delete) |
| **CVSS Vector** | AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H |

---

## Summary

Uploady (108 stars, PHP file upload manager) contains critical vulnerabilities: (1) Path traversal in image editor enabling arbitrary file write via `$_FILES['file']['name']`, (2) Unauthenticated file deletion via AJAX endpoint with weak ownership check, (3) Stored XSS via page content/translations with no output escaping, (4) CSRF on admin custom CSS/JS file write, (5) Hardcoded MySQL root credentials.

---

## Vulnerability Details

### Affected Package/Repository

- **Repository:** Uploady
- **Affected Versions:** Current
- **Patched Version:** N/A (0-day)
**Commit Hash (audited):** `e4b4dbec0b45304b5ab01e36a1003d0c7cc613d5`

---

## CVE-REQUEST-001: Path Traversal / Arbitrary File Write in Image Editor (CVSS 9.0)

**File:** `uploady/actions/update_file.php`, lines 36-95 (action `edit_image`)

```php
$targetFilename = $_FILES['file']['name'];   // UNSANITIZED
$targetPath = $userUploadDir . '/' . $targetFilename;
if (move_uploaded_file($_FILES['file']['tmp_name'], $targetPath)) {
```

No path traversal sanitization on the filename. An attacker can use `../../evil.jpg` to write files outside the intended upload directory.

**PoC:**
```bash
curl -X POST http://target/actions/update_file.php?action=edit_image \
  -b "session=VALID" \
  -F "file=@polyglot.jpg;filename=../../webroot/evil.jpg"
```

The only protection is extension whitelist (jpg,png,gif,bmp,webp,tiff,tif) and MIME check. A polyglot file (valid image + PHP payload) bypasses both.

---

## CVE-REQUEST-002: Unauthenticated File Deletion + IDOR (CVSS 7.5)

**File:** `uploady/actions/delete_file.php`, lines 9-17

```php
$fileID = $utils->sanitize($_POST['file_id']);
$userID = $utils->sanitize($_POST['user_id']);
if ($handler->fileExist($fileID) && $handler->userExist($userID)) {
    // userExist() only checks if ANY file exists with that user_id
    // NOT if the specific file belongs to that user!
    if ($handler->deleteFile($fileID, $userID)) {
        unlink(realpath("../" . UPLOAD_FOLDER . "/{$userID}/{$file->filename}"));
```

No authentication, no CSRF token, weak ownership check. `userExist()` only checks if ANY file exists with that user_id, not if the specific file belongs to that user.

**PoC:**
```bash
curl -X POST http://target/actions/delete_file.php \
  -d "file_id=KNOWN_FILE_ID" \
  -d "user_id=ANY_EXISTING_USER_ID"  # Not necessarily the owner
```

---

## CVE-REQUEST-003: Stored XSS via Page Content (CVSS 8.0)

**File:** `uploady/page.php`, line 28

```php
<?= $page_content->content; ?>    <!-- RAW OUTPUT, NO ESCAPING -->
```

**File:** `uploady/src/Uploady/PageTranslation.php`, lines 43-53

```php
$this->db->bind(":title", $data['title']);     // Stored raw from POST
$this->db->bind(":content", $data['content']); // Stored raw from POST
```

Page titles and content stored directly from POST without sanitization. Output raw without `htmlspecialchars()`. An admin creating a page with `<script>alert(1)</script>` in content triggers XSS for all visitors.

---

## CVE-REQUEST-004: CSRF + Arbitrary File Write in Admin Custom CSS/JS (CVSS 6.5)

**File:** `uploady/admin/custom/actions/save.php`, lines 6-10

```php
if ($_POST['button'] == "css") {
    file_put_contents(APP_PATH . "/assets/css/custom.css", $_POST['editor']);
}
if ($_POST['button'] == "js") {
    file_put_contents(APP_PATH . "/assets/js/custom.js", $_POST['editor']);
}
```

No CSRF token, no admin role check (only `session.php` which confirms logged-in but not admin). Arbitrary content written to CSS/JS files served application-wide.

---

## Additional Findings (16 total):

| # | Vulnerability | CVSS | Type |
|---|--------------|------|------|
| 5 | CSRF bulk file deletion | 7.1 | CSRF |
| 6 | CSRF language status change via GET | 6.1 | CSRF |
| 7 | CSRF admin settings (logo/favicon upload) | 5.4 | CSRF |
| 8 | No auth on file download (info disclosure) | 5.3 | Info Disclosure |
| 9 | Hardcoded MySQL root/empty password | 5.0 | Hardcoded Creds |
| 10 | Weak CSRF token generation (uniqid) | 4.8 | Weak Random |
| 11 | No rate limiting on API endpoint | 5.0 | Missing Rate Limit |
| 13 | Stored XSS via website name in navbar | 3.5 | XSS |
| 16 | Unrestricted access to uploaded files (no .htaccess) | 3.5 | Info Disclosure |

---

## Impact

- **Arbitrary file write** via path traversal in image editor
- **File deletion** without authentication or ownership verification
- **XSS affecting all users** via stored page content
- **Application-wide JS injection** via CSRF on custom JS save
- **File enumeration and download** without authentication

---

## Patches / Fix

1. Sanitize `$_FILES['file']['name']` with `basename()` and reject `..`
2. Require authentication + CSRF token + proper ownership check on file deletion
3. Add `htmlspecialchars()` to ALL output in `page.php` and views
4. Add CSRF tokens to ALL admin action endpoints
5. Add admin role verification (not just logged-in check)
6. Replace `uniqid()` in CSRF token with `random_bytes()`
7. Change default database credentials
8. Add `.htaccess` protection to dynamically created upload directories
9. Add rate limiting to API endpoint

---

## Disclosure Timeline

- **2026-06-28:** All vulnerabilities discovered by Fatullayev Asadbek (Kimdir01)
- **TBD:** Reported to maintainer
- **TBD:** CVE requested via GitHub
- **TBD:** Advisory published

---

## Credits

- Discovered by: Fatullayev Asadbek | GitHub: Kimdir01
- Independent security researcher

---

## References

- CWE-22: Path Traversal
- CWE-79: Cross-Site Scripting
- CWE-352: Cross-Site Request Forgery
- CWE-306: Missing Authentication for Critical Function
