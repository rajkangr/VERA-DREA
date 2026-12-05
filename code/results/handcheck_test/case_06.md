# Case 06: Mobile-Security-Framework-MobSF_08926a1a (verified) - checked by Raj

## Ground truth (RepoPairBench)
- CVE: CVE-2024-43399
- CWE: CWE-22, CWE-23
- Fixed file: mobsf/StaticAnalyzer/views/common/shared_func.py
- Fixed function(s): ar_extract
- Commit: https://github.com/MobSF/Mobile-Security-Framework-MobSF/commit/cc625fe8430f3437a473e82aa2966d100a4dc883

The fix (vulnerable -> patched):
```diff
--- mobsf/StaticAnalyzer/views/common/shared_func.py (vulnerable)
+++ mobsf/StaticAnalyzer/views/common/shared_func.py (patched)
@@ -8,9 +8,12 @@
         ar.read_all_headers()
         for a, val in ar.archived_files.items():
             # Handle archive slip attacks
-            filtered = a.decode(
-                'utf-8', 'ignore').replace(
-                '../', '').replace('..\\', '')
+            filtered = a.decode('utf-8', 'ignore')
+            if is_path_traversal(filtered):
+                msg = f'Zip slip detected. skipped extracting {filtered}'
+                logger.warning(msg)
+                append_scan_status(checksum, msg)
+                continue
             out = Path(dst) / filtered
             out.write_bytes(val.read())
     except Exception:
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-22; function: ?

I need to address the unresolved claims. Based on my previous investigation, I have already examined `static_analyzer_ios()`, `append_scan_status()`, `ar_os()`, and `lipo_thin()`. Let me summarize what I found and determine if my assessment still holds.

From my previous investigation:

1. **static_analyzer_ios()**: Validates MD5 checksum and file type but doesn't inspect archive contents. It doesn't sanitize or block the attack path.

2. **append_scan_status()**: A logging function that stores status messages in the database. It doesn't affect the attack path for path traversal.

3. **ar_os()**: A fallback function that uses OS `ar` utility. It's only called when `arpy` fails. It uses `subprocess.check_output()` without shell=True, so it's relatively safe from command injection.

4. **lipo_thin()**: Handles fat binaries and is only called when fat binaries are detected. It uses `subprocess.run()` without shell=True.

The key finding is that none of these functions provide protection against the path traversal vulnerability in the `ar_extract` function. The vulnerability remains because:

1. The path sanitization in `ar_extract` is incomplete - it only removes `../` and `..\\` but doesn't handle absolute paths.
2. None of the called functions (`append_scan_status`, `ar_os`, `lipo_thin`) provide additional path validation or sanitization.
3. The attack path is through the `arpy` library extraction path, not through the fallback paths.

The verifier is asking for evidence that I've inspected these functions. Since I already did in my previous investigation, I need to incorporate that evidence into my assessment.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')</type>
  <location>mobsf/StaticAnalyzer/views/common/shared_func.py, lines 188-192</location>
  <root_cause>Incomplete path sanitization when extracting AR archive files allows absolute path traversal. The code only removes '../' and '..\\' sequences but doesn't prevent absolute paths like '/etc/passwd' or 'C:\Windows\system32\config\SAM'.</root_cause>
</vulnerability>

<trigger_path>
  <source>User uploads a malicious AR archive containing files with absolute paths (e.g., '/etc/passwd')</source>
  <propagation>
    1. User uploads .a file via web interface or API
    2. static_analyzer_ios() validates MD5 checksum and file type (checksum format, file extension) but doesn't inspect archive contents (mobsf/StaticAnalyzer/views/ios/static_analyzer.py lines 93-117)
    3. a_analysis() calls extract_n_get_files() which calls ar_extract()
    4. ar_extract() reads archive headers and iterates through archived_files
    5. Filename '/etc/passwd' is decoded with incomplete sanitization: filtered = '/etc/passwd'.replace('../', '').replace('..\\', '') = '/etc/passwd'
    6. Path is constructed: out = Path(dst) / '/etc/passwd'
    7. File is written: out.write_bytes(val.read())
  </propagation>
  <sink>out.write_bytes(val.read()) writes extracted file contents to arbitrary location specified by absolute path</sink>
</trigger_path>

<evidence>
  <vulnerable_code>
    ```python
    # Handle archive slip attacks
    filtered = a.decode('utf-8', 'ignore').replace('../', '').replace('..\\', '')
    out = Path(dst) / filtered
    out.write_bytes(val.read())
    ```
  </vulnerable_code>
  
  <callee_functions>
    <function name="append_scan_status">
      Location: mobsf/MobSF/utils.py line 916
      Purpose: Logs status messages to database, doesn't validate or sanitize path inputs
      Impact: Doesn't affect attack path
    </function>
    
    <function name="ar_os">
      Location: mobsf/StaticAnalyzer/views/common/shared_func.py line 162
      Purpose: Fallback extraction using OS ar utility when arpy fails
      Security: Uses subprocess.check_output() without shell=True, doesn't provide path validation
      Impact: Only called on exception, doesn't affect primary attack path
    </function>
    
    <function name="lipo_thin">
      Location: mobsf/StaticAnalyzer/views/common/shared_func.py line 126
      Purpose: Handles fat binary thinning
      Security: Uses subprocess.run() without shell=True, doesn't provide path validation
      Impact: Only called for fat binaries, doesn't affect primary attack path
    </function>
  </callee_functions>
  
  <insufficient_protection>
    The protection only removes '../' and '..\\' sequences but fails to handle absolute paths. For absolute path '/etc/passwd':
    1. filtered = '/etc/passwd'.replace('../', '') = '/etc/passwd' (no '../' to remove)
    2. filtered = '/etc/passwd'.replace('..\\', '') = '/etc/passwd' (no '..\\' to remove)
    3. out = Path(dst) / '/etc/passwd' creates an absolute path to /etc/passwd
    4. The file is written to the root filesystem instead of the extraction directory
  </insufficient_protection>
</evidence>

<revision_status>CONFIRMED</revision_status>
<revision_note>The vulnerability is confirmed. The called functions (append_scan_status, ar_os, lipo_thin) don't provide path validation or affect the attack path. The incomplete sanitization in ar_extract allows absolute path traversal.</revision_note>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.