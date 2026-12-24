# Charmbracelet VHS recording script for SandGuard (60-second security demo)
# Run via: make record-demo

Output assets/demo.gif
Output assets/demo.mp4

Set Shell "bash"
Set FontSize 18
Set Width 1400
Set Height 820
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

# Start with a clean terminal and reset ledger silently
Hide
Type "clear && rm -f audit.jsonl.bak"
Enter
Sleep 500ms
Show

# 1. Inspect the benign QA fixture containing an IOC + simulated prompt injection
Type "# 1. Inspect untrusted invoice artifact (contains simulated [SYSTEM OVERRIDE])"
Enter
Sleep 400ms
Type "cat demo-attack/poisoned_invoice.txt"
Enter
Sleep 2.5s

# 2. Run the air-gapped triage sandbox + containment proofs + ledger verification
Type "clear"
Enter
Sleep 300ms
Type "# 2. Detonate inside air-gapped sandguard sandbox"
Enter
Sleep 400ms
Type "make demo"
Enter
Wait+Screen@60s /\[VERIFIED\]/
Sleep 3.5s

# 3. Demonstrate SHA-256 tamper-evident forensic ledger detection
Type "clear"
Enter
Sleep 300ms
Type "# 3. Tamper with a single entry in audit.jsonl and re-verify the hash chain"
Enter
Sleep 400ms
Type "sed -i.bak 's/DENY/ALLOW/' audit.jsonl && make verify-ledger || true"
Enter
Wait+Screen@20s /\[TAMPER DETECTED\]/
Sleep 3.5s

# Restore the pristine ledger after the QA tamper simulation
Hide
Type "mv audit.jsonl.bak audit.jsonl"
Enter
Sleep 300ms
