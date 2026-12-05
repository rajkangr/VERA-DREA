# Case 29: plotai_e7fbb94a (verified) - checked by Saksham

## Ground truth (RepoPairBench)
- CVE: CVE-2025-1497
- CWE: CWE-77, CWE-94
- Fixed file: plotai/code/executor.py
- Fixed function(s): run
- Commit: https://github.com/mljar/plotai/commit/bdcfb13484f0b85703a4c1ddfd71cb21840e7fde

The fix (vulnerable -> patched):
```diff
(no code in the dataset entry)
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-94; function: run

Based on my thorough analysis of the codebase, I can now provide a definitive security assessment. The `run` method in `executor.py` is **VULNERABLE** due to arbitrary code execution without proper safeguards.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-94 Improper Control of Generation of Code ('Code Injection')</type>
  <location>plotai/code/executor.py, run() method line with exec(tmp_code, globals_env, locals_env)</location>
  <root_cause>The executor.run() method accepts untrusted Python code from an LLM and executes it without any sandboxing, validation, or security restrictions. The exec() function is called with full global environment access, allowing arbitrary system commands, file operations, and other dangerous actions.</root_cause>
</vulnerability>

<trigger_path>
  <source>User input provided to PlotAI application that gets sent to OpenAI API, which returns generated Python code</source>
  <propagation>1. LLM-generated code returned as 'response' variable in plotai.py (line 39)
2. Passed to executor.run(response, globals(), {"df":self.df, "x": self.x, "y": self.y, "z": self.z})
3. In executor.py run() method: code filtered for markdown backticks but otherwise unchanged
4. Processed code executed via exec(tmp_code, globals_env, locals_env)</propagation>
  <sink>exec(tmp_code, globals_env, locals_env) - arbitrary Python code execution with full privileges</sink>
</trigger_path>

<evidence>
  Vulnerable code in plotai/code/executor.py:
  def run(self, code, globals_env=None, locals_env=None):
      try:
          tmp_code = ""
          for line in code.split("\n"):
              if not line.startswith("```"):
                  tmp_code += line + "\n"
          
          exec(tmp_code, globals_env, locals_env)  # VULNERABLE - arbitrary code execution
      except Exception as e:
          return str(e)
      return None

  Usage in plotai/plotai.py line 39:
  error = executor.run(response, globals(), {"df":self.df, "x": self.x, "y": self.y, "z": self.z})

  The existing check (if not line.startswith("```")) only filters markdown code blocks but provides no security protection. 
  The globals() function gives executed code access to all imported modules (like os, subprocess, etc.) enabling full system access.
  Even the project's README acknowledges this security risk: "PlotAI is executing Python code returned by LLM, it can be dangerous and unsafe."
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.