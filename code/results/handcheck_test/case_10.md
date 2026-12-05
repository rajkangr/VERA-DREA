# Case 10: ParlAI_9c2f5562 (drea) - checked by Raj

## Ground truth (RepoPairBench)
- CVE: CVE-2021-39207
- CWE: CWE-502
- Fixed file: parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py
- Fixed function(s): _get_shared_models
- Commit: https://github.com/facebookresearch/ParlAI/commit/4374fa2aba383db6526ab36e939eb1cf8ef99879

The fix (vulnerable -> patched):
```diff
--- parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py (vulnerable)
+++ parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py (patched)
@@ -1,4 +1,9 @@
 def _get_shared_models(self, args: "DictConfig") -> Dict[str, dict]:
-        """
-        Return a dictionary whose values are the shared models.
-        """
+        with open(args.blueprint.model_opt_path) as f:
+            all_model_opts = yaml.safe_load(f.read())
+        active_model_opts = {
+            model: opt
+            for model, opt in all_model_opts.items()
+            if self.conversations_needed[model] > 0
+        }
+        return TurkLikeAgent.get_bot_agents(args=args, model_opts=active_model_opts)
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-502; function: ?

Based on my thorough analysis of the codebase, I have identified a concrete, exploitable vulnerability. Let me provide my security assessment:

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-502 Deserialization of Untrusted Data</type>
  <location>/parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py lines 456 and 560</location>
  <root_cause>Unsafe YAML deserialization using yaml.load() without specifying a Loader parameter, allowing arbitrary Python code execution through malicious YAML content.</root_cause>
</vulnerability>

<trigger_path>
  <source>Command-line argument: mephisto.blueprint.model_opt_path=/path/to/evil.yaml</source>
  <propagation>
    1. User provides malicious YAML file path via Hydra configuration system
    2. Path stored in args.blueprint.model_opt_path during task initialization
    3. _get_shared_models() function opens the file without path sanitization
    4. File content read and passed to yaml.load() without Loader parameter
    5. Default FullLoader executes Python objects embedded in YAML
  </propagation>
  <sink>yaml.load(f.read()) at lines 456 and 560</sink>
</trigger_path>

<evidence>
  <code_quotes>
    // Vulnerable code in ModelChatBlueprint (line 456):
    with open(args.blueprint.model_opt_path) as f:
        all_model_opts = yaml.load(f.read())
    
    // Vulnerable code in ModelImageChatBlueprint (line 560):
    with open(args.blueprint.model_opt_path) as f:
        model_opts = yaml.load(f.read())
  </code_quotes>
  
  <insufficient_protection>
    The code only checks if the file exists (line 527-530) but does not validate the file path for:
    1. Directory traversal attacks (e.g., "../../etc/passwd")
    2. Symbolic link attacks
    3. File permission validation
    4. Content validation before deserialization
    
    While the ModelImageChatBlueprint has some path expansion (os.path.expanduser()), 
    the ModelChatBlueprint implementation lacks even this basic protection.
    
    The yaml.load() call defaults to FullLoader which allows Python object deserialization,
    whereas safe usage would require Loader=yaml.SafeLoader or yaml.safe_load().
    
    Comparison: chat_service/utils/config.py line 39 correctly uses Loader=yaml.SafeLoader,
    demonstrating awareness of the issue elsewhere in the codebase.
  </insufficient_protection>
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.