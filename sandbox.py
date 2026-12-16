import sys
import io
import traceback
import ast

class CodeSafetyChecker(ast.NodeVisitor):
    """Static analysis to prevent dangerous operations in generated code."""
    FORBIDDEN_MODULES = {'os', 'sys', 'subprocess', 'shutil', 'socket', 'ctypes'}
    FORBIDDEN_FUNCTIONS = {'eval', 'exec', 'open', 'input', '__import__'}

    def visit_Import(self, node):
        for alias in node.names:
            base_name = alias.name.split('.')[0]
            if base_name in self.FORBIDDEN_MODULES:
                raise SecurityError(f"Importing module '{base_name}' is strictly forbidden.")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            base_name = node.module.split('.')[0]
            if base_name in self.FORBIDDEN_MODULES:
                raise SecurityError(f"Importing from module '{base_name}' is strictly forbidden.")
        self.generic_visit(node)

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id in self.FORBIDDEN_FUNCTIONS:
            raise SecurityError(f"Calling function '{node.func.id}' is strictly forbidden.")
        self.generic_visit(node)

class SecurityError(Exception):
    pass

def execute_ai_code(code_string: str):
    """Safely parse, validate, and execute AI-generated Python code."""
    print("--- Analyzing Code Safety ---")
    try:
        tree = ast.parse(code_string)
        checker = CodeSafetyChecker()
        checker.visit(tree)
        print("[+] Static analysis passed. No forbidden operations found.")
    except SecurityError as e:
        print(f"[-] Security Violation: {e}")
        return
    except SyntaxError as e:
        print(f"[-] Syntax Error: {e}")
        return

    print("--- Executing Code in Restricted Environment ---")
    # Redirect stdout to capture output safely
    old_stdout = sys.stdout
    new_stdout = io.StringIO()
    sys.stdout = new_stdout

    # Restricted global scope
    safe_globals = {
        "__builtins__": {
            "print": print,
            "range": range,
            "len": len,
            "str": str,
            "int": int,
            "float": float,
            "list": list,
            "dict": dict,
        }
    }

    try:
        # Execute within isolated namespace
        exec(code_string, safe_globals)
        output = new_stdout.getvalue()
        print("[+] Execution successful.\nOutput:")
        print(output)
    except Exception:
        print("[-] Runtime Error during execution:")
        traceback.print_exc()
    finally:
        sys.stdout = old_stdout

if __name__ == "__main__":
    # Example 1: Safe AI-generated code
    safe_code = '''
def calculate_factorial(n):
    res = 1
    for i in range(1, n + 1):
        res *= i
    return res

print(f"Factorial of 5 is: {calculate_factorial(5)}")
'''
    print("TEST 1: Safe Code")
    execute_ai_code(safe_code)

    print("\n" + "="*40 + "\n")

    # Example 2: Malicious/Unsafe AI-generated code
    unsafe_code = '''
import os
os.system("echo 'Attempting dangerous system command'")
'''
    print("TEST 2: Unsafe Code")
    execute_ai_code(unsafe_code)
