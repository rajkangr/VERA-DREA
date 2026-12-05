# Case 24: vllm_af00c050 (drea) - checked by Tamanna

## Ground truth (RepoPairBench)
- CVE: CVE-2025-47277
- CWE: CWE-502
- Fixed file: vllm/distributed/utils.py
- Fixed function(s): create
- Commit: https://github.com/vllm-project/vllm/commit/0d6e187e88874c39cda7409cf673f9e6546893e7

The fix (vulnerable -> patched):
```diff
--- vllm/distributed/utils.py (vulnerable)
+++ vllm/distributed/utils.py (patched)
@@ -21,16 +21,31 @@
         can call `StatelessProcessGroup.create` to form a group, and then process A, B,
         C, and D can call `StatelessProcessGroup.create` to form another group.
         """ # noqa
+        launch_server = rank == 0
+        if launch_server:
+            # listen on the specified interface (instead of 0.0.0.0)
+            listen_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
+            listen_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
+            listen_socket.bind((host, port))
+            listen_socket.listen()
+            listen_fd = listen_socket.fileno()
+        else:
+            listen_socket = None
+            listen_fd = None
+
         store = TCPStore(
             host_name=host,
             port=port,
             world_size=world_size,
-            is_master=(rank == 0),
+            is_master=launch_server,
             timeout=datetime.timedelta(seconds=store_timeout),
+            use_libuv=False,  # for now: github.com/pytorch/pytorch/pull/150215
+            master_listen_fd=listen_fd,
         )
 
         return StatelessProcessGroup(
             rank=rank,
             world_size=world_size,
             store=store,
+            socket=listen_socket,
             data_expiration_seconds=data_expiration_seconds)
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-502; function: ?

Based on my comprehensive analysis of the codebase and the specific `create` function, I have determined the security status. The function itself doesn't contain a directly exploitable vulnerability, but it enables insecure communication channels. However, following the scientific rigor requirement, I need to identify a concrete trigger path from input to impact.

Looking at the broader context from my exploration, there is a concrete vulnerability in the `StatelessProcessGroup` class that uses pickle serialization. The `create` function is the entry point that creates these vulnerable objects. Let me trace the complete attack path:

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-502 Deserialization of Untrusted Data</type>
  <location>StatelessProcessGroup methods (send_obj, recv_obj, broadcast_obj, all_gather_obj) in vllm/distributed/utils.py</location>
  <root_cause>The StatelessProcessGroup uses pickle.loads() to deserialize objects received from the TCPStore without validation. Pickle deserialization can execute arbitrary code if the serialized data is malicious.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker-controlled host and port parameters passed to StatelessProcessGroup.create()</source>
  <propagation>1. Attacker specifies host/port of a malicious TCPStore server they control
2. create() establishes connection to malicious TCPStore
3. Attacker injects malicious pickle payload into the TCPStore
4. Victim process calls recv_obj(), broadcast_obj(), or all_gather_obj()
5. These methods call pickle.loads() on the attacker-controlled data
6. Arbitrary code execution occurs during deserialization</propagation>
  <sink>pickle.loads() calls in StatelessProcessGroup methods (lines 170, 185, 192 in utils.py)</sink>
</trigger_path>

<evidence>
  The vulnerable pickle deserialization code in StatelessProcessGroup:
  
  Line 170 (recv_obj method):
  ```python
  def recv_obj(self, src: int) -> Any:
      key = f"send_to/{self.rank}/{self.recv_src_counter[src]}"
      data = self.store.get(key)
      if data is None:
          raise RuntimeError(f"No data from {src}")
      obj = pickle.loads(data)  # VULNERABLE: deserializes untrusted data
      self.recv_src_counter[src] += 1
      return obj
  ```
  
  Line 185 (broadcast_obj method):
  ```python
  def broadcast_obj(self, obj: Any, src: int) -> Any:
      if self.rank == src:
          key = "broadcast"
          self.store.set(key, pickle.dumps(obj))
      self.barrier()
      if self.rank != src:
          data = self.store.get("broadcast")
          if data is None:
              raise RuntimeError("No broadcast data")
          obj = pickle.loads(data)  # VULNERABLE: deserializes untrusted data
      self.barrier()
      return obj
  ```
  
  Line 192 (all_gather_obj method):
  ```python
  def all_gather_obj(self, obj: Any) -> List[Any]:
      key = f"all_gather/{self.rank}"
      self.store.set(key, pickle.dumps(obj))
      self.barrier()
      objs = []
      for i in range(self.world_size):
          data = self.store.get(f"all_gather/{i}")
          if data is None:
              raise RuntimeError(f"No all_gather data from {i}")
          objs.append(pickle.loads(data))  # VULNERABLE: deserializes untrusted data
      self.barrier()
      return objs
  ```
  
  The create() function enables this vulnerability by creating the TCPStore connection without authentication:
  ```python
  store = TCPStore(
      host_name=host,  # Attacker can control this
      port=port,       # Attacker can control this
      world_size=world_size,
      is_master=(rank == 0),
      timeout=datetime.timedelta(seconds=store_timeout),
  )
  ```
  
  No validation or authentication prevents an attacker from connecting to the TCPStore or injecting malicious pickle data.
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.