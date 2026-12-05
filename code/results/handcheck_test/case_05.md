# Case 05: pdfminer.six_8678968f (drea) - checked by Saksham

## Ground truth (RepoPairBench)
- CVE: CVE-2025-64512
- CWE: CWE-502
- Fixed file: pdfminer/cmapdb.py
- Fixed function(s): _load_data
- Commit: https://github.com/pdfminer/pdfminer.six/commit/b808ee05dd7f0c8ea8ec34bdf394d40e63501086

The fix (vulnerable -> patched):
```diff
--- pdfminer/cmapdb.py (vulnerable)
+++ pdfminer/cmapdb.py (patched)
@@ -8,8 +8,14 @@
         )
         for directory in cmap_paths:
             path = os.path.join(directory, filename)
-            if os.path.exists(path):
-                gzfile = gzip.open(path)
+            # Resolve paths to prevent directory traversal
+            resolved_path = os.path.realpath(path)
+            resolved_directory = os.path.realpath(directory)
+            # Check if resolved path is within the intended directory
+            if not resolved_path.startswith(resolved_directory + os.sep):
+                continue
+            if os.path.exists(resolved_path):
+                gzfile = gzip.open(resolved_path)
                 try:
                     return type(str(name), (), pickle.loads(gzfile.read()))
                 finally:
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-502; function: loads

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-502 Deserialization of Untrusted Data</type>
  <location>pdfminer/cmapdb.py, line 246: `pickle.loads(gzfile.read())`</location>
  <root_cause>Unsafe pickle deserialization of attacker-controlled file content without any validation or safe unpickling mechanisms, allowing arbitrary code execution.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker-controlled PDF file with malicious CMap name (e.g., from font specifications, CIDSystemInfo, or content streams)</source>
  <propagation>
    1. PDF parser extracts CMap name from attacker-controlled content
    2. `literal_name()` converts to string
    3. `get_cmap()` or `get_unicode_map()` receives the name
    4. `_load_data()` processes name with minimal sanitization (only null byte removal)
    5. Constructs filename `"{name}.pickle.gz"` without path traversal protection
    6. Searches predefined paths (CMAP_PATH env var, /usr/share/pdfminer/, module cmap directory)
    7. Loads and deserializes pickle file using `pickle.loads()`
  </propagation>
  <sink>`pickle.loads(gzfile.read())` at line 246</sink>
</trigger_path>

<evidence>
  Vulnerable code in pdfminer/cmapdb.py lines 233-249:
  ```python
  @classmethod
  def _load_data(cls, name: str) -> Any:
      name = name.replace("\0", "")  # Only removes null bytes
      filename = "%s.pickle.gz" % name  # No path traversal protection
      log.debug("loading: %r", name)
      cmap_paths = (
          os.environ.get("CMAP_PATH", "/usr/share/pdfminer/"),  # Attacker can set CMAP_PATH
          os.path.join(os.path.dirname(__file__), "cmap"),
      )
      for directory in cmap_paths:
          path = os.path.join(directory, filename)
          if os.path.exists(path):
              gzfile = gzip.open(path)
              try:
                  return type(str(name), (), pickle.loads(gzfile.read()))  # UNSAFE!
              finally:
                  gzfile.close()
      raise CMapDB.CMapNotFound(name)
  ```

  Insufficient protection:
  1. Only null bytes are removed from `name`, allowing path traversal sequences (`../`)
  2. No validation that the resolved path stays within allowed directories
  3. `pickle.loads()` is used directly without safe unpickling
  4. CMAP_PATH environment variable can be controlled by attacker with local access
  5. File must exist in search paths, but attacker with write access to those directories can plant malicious pickle files

  Attacker-controlled input sources:
  - From `pdffont.py`: `PDFCIDFont._get_cmap_name()` extracts from PDF font specifications
  - From `cmapdb.py`: `CMapParser.do_keyword()` reads from PDF content streams  
  - From `pdffont.py`: `cidcoding` constructed from CIDSystemInfo in PDF fonts

  All these sources parse attacker-controlled PDF content, making the `name` parameter fully attacker-controlled.
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.