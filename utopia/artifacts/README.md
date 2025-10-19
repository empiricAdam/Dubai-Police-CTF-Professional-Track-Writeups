# Artifacts Directory

This directory contains all working files created during the exploitation process of the UTOPIA Smart City CTF challenge.

## Contents

### Session Cookies
- `cookies*.txt` - Various session cookie files from testing different login attempts

### HTML Response Files
- `*.html` - Saved HTTP responses during reconnaissance and exploitation
  - `login.html` - Login page HTML
  - `response.html` - Dashboard response
  - `add_form.html` - Add property form
  - `page2.html` - Dashboard page 2
  - Various SQL injection test responses

### Development Scripts
- `solve_attempt.py` - Initial exploit attempts
- `blind_sqli.py` - Blind SQL injection tests
- `final_exploit.py` - Final working exploit (prototype of main exploit.py)

### Notes
- `exploit_notes.md` - Working notes during vulnerability discovery
- `test_sql.txt` - SQL syntax testing and payload development

## Purpose

These files are kept for:
- **Documentation**: Shows the exploration and discovery process
- **Reference**: Useful for understanding how the exploit was developed
- **Learning**: Demonstrates the iterative nature of vulnerability research

## Note

The final, clean exploit script is `../exploit.py` in the parent directory.
All working attempts and iterations are preserved here for reference.
