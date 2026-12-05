# Case 28: quart_8670411d (verified) - checked by Tamanna

## Ground truth (RepoPairBench)
- CVE: CVE-2024-49767
- CWE: CWE-400, CWE-770
- Fixed file: src/quart/formparser.py
- Fixed function(s): parse
- Commit: https://github.com/pallets/quart/commit/5e78c4169b8eb66b91ead3e62d44721b9e1644ee

The fix (vulnerable -> patched):
```diff
--- src/quart/formparser.py (vulnerable)
+++ src/quart/formparser.py (patched)
@@ -1,20 +1,59 @@
 async def parse(
-        self,
-        body: Body,
-        mimetype: str,
-        content_length: int | None,
-        options: dict[str, str] | None = None,
+        self, body: Body, boundary: bytes, content_length: int
     ) -> tuple[MultiDict, MultiDict]:
-        if options is None:
-            options = {}
+        container: IO[bytes] | list[bytes]
+        _write: Callable[[bytes], Any]
 
-        parse_func = self.get_parse_func(mimetype, options)
+        parser = MultipartDecoder(boundary, self.max_form_memory_size)
 
-        if parse_func is not None:
-            try:
-                return await parse_func(self, body, mimetype, content_length, options)
-            except ValueError:
-                if not self.silent:
-                    raise
+        fields = []
+        files = []
 
-        return self.cls(), self.cls()
+        current_part: Field | File
+        field_size: int | None = None
+        async for data in body:
+            parser.receive_data(data)
+            event = parser.next_event()
+            while not isinstance(event, (Epilogue, NeedData)):
+                if isinstance(event, Field):
+                    current_part = event
+                    field_size = 0
+                    container = []
+                    _write = container.append
+                elif isinstance(event, File):
+                    current_part = event
+                    field_size = None
+                    container = self.start_file_streaming(event, content_length)
+                    _write = container.write
+                elif isinstance(event, Data):
+                    if field_size is not None:
+                        field_size += len(event.data)
+
+                        if field_size > self.max_form_memory_size:
+                            raise RequestEntityTooLarge()
+
+                    _write(event.data)
+                    if not event.more_data:
+                        if isinstance(current_part, Field):
+                            value = b"".join(container).decode(
+                                self.get_part_charset(current_part.headers), "replace"
+                            )
+                            fields.append((current_part.name, value))
+                        else:
+                            container = cast(IO[bytes], container)
+                            container.seek(0)
+                            files.append(
+                                (
+                                    current_part.name,
+                                    self.file_storage_cls(
+                                        container,
+                                        current_part.filename,
+                                        current_part.name,
+                                        headers=current_part.headers,
+                                    ),
+                                )
+                            )
+
+                event = parser.next_event()
+
+        return self.cls(fields), self.cls(files)
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-22; function: save

Now I have the complete picture. The `get_parse_func` method doesn't affect the path traversal vulnerability since it's just a dictionary lookup. The real issue is in the `FileStorage.save()` method which lacks path sanitization. Let me update my assessment based on this additional information.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')</type>
  <location>FileStorage.save() method in /src/quart/datastructures.py:24-36</location>
  <root_cause>The FileStorage.save() method accepts arbitrary PathLike destinations without performing any path traversal validation, sanitization, or normalization. When applications use this method with user-supplied filenames from multipart form data, attackers can write files to arbitrary locations on the filesystem.</root_cause>
</vulnerability>

<trigger_path>
  <source>User-supplied multipart form data containing a file upload with malicious filename (e.g., "../../../etc/passwd")</source>
  <propagation>
    1. User uploads a file with malicious filename through multipart/form-data request with Content-Type: multipart/form-data
    2. FormDataParser.get_parse_func() looks up parser for mimetype - returns _parse_multipart (line 53-54)
    3. _parse_multipart extracts boundary and creates MultiPartParser (lines 84-93)
    4. MultiPartParser processes multipart data and extracts user-controlled filename (line 206)
    5. FileStorage object is created with user-controlled filename (line 203-208)
    6. Application calls FileStorage.save(destination) where destination could be user-controlled or derived from user-controlled filename
  </propagation>
  <sink>The FileStorage.save() method writes file content to user-controlled destination path without path traversal prevention (lines 24-36)</sink>
</trigger_path>

<evidence>
  From /src/quart/datastructures.py:24-36 - No path sanitization in save():
  ```python
  async def save(self, destination: PathLike, buffer_size: int = 16384) -> None:
      """Save the file to the destination.
      
      Arguments:
          destination: A filename (str) or file object to write to.
          buffer_size: Buffer size to keep in memory.
      """
      async with async_open(destination, "wb") as file_:
          data = self.stream.read(buffer_size)
          while data != b"":
              await file_.write(data)
              data = self.stream.read(buffer_size)
  ```

  From /src/quart/formparser.py:53-54 - get_parse_func doesn't affect the vulnerability:
  ```python
  def get_parse_func(self, mimetype: str, options: dict[str, str]) -> ParserFunc | None:
      return self.parse_functions.get(mimetype)
  ```

  From /src/quart/formparser.py:203-208 - User-controlled filename stored without sanitization:
  ```python
  self.file_storage_cls(
      container,
      current_part.filename,  # User-controlled without sanitization
      current_part.name,
      headers=current_part.headers,
  )
  ```

  Critical Finding: No secure_filename(), path normalization, or traversal checks anywhere in the codebase.
</evidence>

<revision_status>CONFIRMED</revision_status>
<revision_note>The investigation of get_parse_func confirmed it's just a dictionary lookup that doesn't affect the path traversal vulnerability. The FileStorage.save() method still lacks any path sanitization or traversal prevention as evidenced by the code.</revision_note>

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.