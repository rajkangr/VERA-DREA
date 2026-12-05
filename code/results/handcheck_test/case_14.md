# Case 14: calibre-web_0f0215bf (verified) - checked by Raj

## Ground truth (RepoPairBench)
- CVE: CVE-2022-0766, CVE-2022-0767
- CWE: CWE-918
- Fixed file: cps/helper.py
- Fixed function(s): save_cover_from_url
- Commit: https://github.com/janeczku/calibre-web/commit/965352c8d96c9eae7a6867ff76b0db137d04b0b8

The fix (vulnerable -> patched):
```diff
--- cps/helper.py (vulnerable)
+++ cps/helper.py (patched)
@@ -3,10 +3,10 @@
         if not cli.allow_localhost:
             # 127.0.x.x, localhost, [::1], [::ffff:7f00:1]
             ip = socket.getaddrinfo(urlparse(url).hostname, 0)[0][4][0]
-            if ip.startswith("127.") or ip.startswith('::ffff:7f') or ip == "::1":
+            if ip.startswith("127.") or ip.startswith('::ffff:7f') or ip == "::1" or ip == "0.0.0.0" or ip == "::":
                 log.error("Localhost was accessed for cover upload")
                 return False, _("You are not allowed to access localhost for cover uploads")
-        img = requests.get(url, timeout=(10, 200))      # ToDo: Error Handling
+        img = requests.get(url, timeout=(10, 200), allow_redirects=False)      # ToDo: Error Handling
         img.raise_for_status()
         return save_cover(img, book_path)
     except (socket.gaierror,
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-918; function: save_cover_from_url

Based on my investigation of the specific unresolved claims, I need to analyze my findings. Let me review:

1. **edit_book function validation**: The function does NOT validate or sanitize the URL before passing it to `save_cover_from_url`. It only checks permissions and handles a special case for generic covers.

2. **save_cover function**: This function validates image content type but does NOT affect the SSRF vulnerability path. The SSRF occurs when `requests.get()` is called in `save_cover_from_url`, before `save_cover` is even called.

3. **The key finding remains**: The SSRF protection only blocks specific localhost addresses but does NOT block:
   - Private IP ranges (10.x.x.x, 192.168.x.x, 172.16.x.x-172.31.x.x)
   - Other IPv6 loopback representations
   - Link-local addresses (169.254.x.x)
   - `0.0.0.0`

The attack path is still valid: user-controlled URL → edit_book → save_cover_from_url → insufficient localhost check → requests.get() to attacker-controlled internal address.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-918 Server-Side Request Forgery (SSRF)</type>
  <location>cps/helper.py:save_cover_from_url() function</location>
  <root_cause>Insufficient SSRF protection that only blocks specific localhost addresses but allows access to private/internal network addresses, link-local addresses, and other internal IP ranges.</root_cause>
</vulnerability>

<trigger_path>
  <source>User-controlled cover_url form field in web interface (templates/book_edit.html)</source>
  <propagation>
    1. User submits book edit form with cover_url parameter
    2. editbooks.py:edit_book() receives URL via request.form.to_dict()["cover_url"]
    3. edit_book() calls helper.save_cover_from_url(url, book_path) with no URL validation
    4. save_cover_from_url() performs insufficient localhost check (only blocks 127.x.x.x, ::1, ::ffff:7f00:x)
    5. save_cover_from_url() makes HTTP request using requests.get(url, timeout=(10, 200)) to attacker-controlled URL
  </propagation>
  <sink>requests.get() call to attacker-controlled URL (line 741 of helper.py)</sink>
</trigger_path>

<evidence>
  Vulnerable code in cps/helper.py lines 734-741:
  ```python
  if not cli.allow_localhost:
      # 127.0.x.x, localhost, [::1], [::ffff:7f00:1]
      ip = socket.getaddrinfo(urlparse(url).hostname, 0)[0][4][0]
      if ip.startswith("127.") or ip.startswith('::ffff:7f') or ip == "::1":
          log.error("Localhost was accessed for cover upload")
          return False, _("You are not allowed to access localhost for cover uploads")
  img = requests.get(url, timeout=(10, 200))
  ```

  The check is insufficient because it ONLY blocks:
  - 127.x.x.x (IPv4 localhost)
  - ::1 (IPv6 localhost) 
  - ::ffff:7f00:x (IPv4-mapped IPv6 localhost)

  But it does NOT block:
  - Private IP ranges: 10.x.x.x, 192.168.x.x, 172.16.x.x-172.31.x.x
  - Link-local addresses: 169.254.x.x
  - 0.0.0.0 (often resolves to localhost)
  - Other IPv6 loopback representations
  - Internal network services accessible via private IP addresses

  No URL validation occurs in edit_book() before passing to save_cover_from_url().
  The save_cover() function only validates image content type AFTER the HTTP request is made.
</evidence>

<revision_status>CONFIRMED</revision_status>
<revision_note>The investigation confirmed that edit_book() passes URLs without validation and save_cover() only validates image content after the HTTP request, not affecting the SSRF vulnerability path. The localhost check remains insufficient for SSRF protection.</revision_note>

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.