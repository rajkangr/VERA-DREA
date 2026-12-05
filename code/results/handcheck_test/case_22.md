# Case 22: pdm_7fbe4838 (drea) - checked by Raj

## Ground truth (RepoPairBench)
- CVE: CVE-2023-45805
- CWE: CWE-20
- Fixed file: src/pdm/models/repositories.py
- Fixed function(s): _read_lockfile
- Commit: https://github.com/pdm-project/pdm/commit/6853e2642dfa281d4a9958fbc6c95b7e32d84831

The fix (vulnerable -> patched):
```diff
--- src/pdm/models/repositories.py (vulnerable)
+++ src/pdm/models/repositories.py (patched)
@@ -1,5 +1,6 @@
 def _read_lockfile(self, lockfile: Mapping[str, Any]) -> None:
         root = self.environment.project.root
+        static_urls = self.environment.project.lockfile.static_urls
         with cd(root):
             for package in lockfile.get("package", []):
                 version = package.get("version")
@@ -14,6 +15,10 @@
                     req.url = path_to_url(posixpath.join(root, req.path))  # type: ignore[attr-defined]
                 can = make_candidate(req, name=package_name, version=version)
                 can.hashes = package.get("files", [])
+                if not static_urls and any("url" in f for f in can.hashes):
+                    raise PdmException(
+                        "Static URLs are not allowed in lockfile unless enabled by `pdm lock --static-urls`."
+                    )
                 can_id = self._identify_candidate(can)
                 self.packages[can_id] = can
                 candidate_info: CandidateInfo = (
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-22; function: _read_lockfile

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')</type>
  <location>src/pdm/models/repositories.py line 500 in LockedRepository._read_lockfile()</location>
  <root_cause>The function uses posixpath.join() with user-controlled input (req.path from lockfile) to construct file paths, then passes them to path_to_url() which normalizes but does not restrict the path to the project directory. This allows path traversal attacks that can read arbitrary files on the filesystem.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker-controlled lockfile (pdm.lock) containing malicious package definitions with path traversal sequences</source>
  <propagation>
    1. Lockfile is parsed from TOML format (user-controlled)
    2. _read_lockfile() extracts package data including "path" field
    3. req.path is populated from attacker-controlled lockfile data
    4. Line 500: posixpath.join(root, req.path) constructs path with traversal sequences
    5. path_to_url() normalizes path but doesn't restrict to project directory
    6. Resulting URL points to files outside project boundaries
  </propagation>
  <sink>path_to_url(posixpath.join(root, req.path)) - constructs file:// URLs pointing to arbitrary locations</sink>
</trigger_path>

<evidence>
  Vulnerable code at line 500:
  ```python
  if req.is_file_or_url and req.path and not req.url:  # type: ignore[attr-defined]
      req.url = path_to_url(posixpath.join(root, req.path))  # type: ignore[attr-defined]
  ```
  
  The path_to_url() function does normalize paths but doesn't restrict them:
  ```python
  def path_to_url(path: str) -> str:
      path = os.path.normpath(os.path.abspath(path))
      url = parse.urljoin("file:", pathname2url(path))
      return url
  ```
  
  Attack example: If project root is "/home/user/project" and attacker sets req.path to "../../../etc/passwd", then:
  - posixpath.join("/home/user/project", "../../../etc/passwd") = "/home/user/project/../../../etc/passwd"
  - os.path.abspath("/home/user/project/../../../etc/passwd") = "/etc/passwd"
  - Resulting URL: file:///etc/passwd
  
  This vulnerability exists despite os.path.abspath() being used, because abspath() resolves the path traversal sequences rather than preventing them.
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.