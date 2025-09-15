# Commands Used – Forela Incident Response

This file contains all the commands I used to investigate the Forela breach logs.

---

## Step 1 — Prepare Logs
```bash
cd ~/Downloads/Logs
ls -lh *.evtx

python3 /usr/bin/evtx_dump.py 'Security.evtx' > security.xml
python3 /usr/bin/evtx_dump.py 'Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx' > rcm.xml
python3 /usr/bin/evtx_dump.py 'Microsoft-Windows-SmartScreen%4Debug.evtx' > smartscreen.xml
python3 /usr/bin/evtx_dump.py 'Microsoft-Windows-PowerShell%4Operational.evtx' > ps_op.xml

awk 'BEGIN{RS="</Event>"} /<EventID[^>]*>1149/ {print $0"</Event>"}' rcm.xml > rcm_1149.xml
wc -l rcm_1149.xml
sed -n '1,200p' rcm_1149.xml

xmlstarlet sel -t -m "//Event[System/EventID='1102']" \
-v "concat(System/TimeCreated/@SystemTime,' | cleared')" -n security.xml | sed -n '1,20p'

python3 /usr/bin/evtx_dump.py 'Microsoft-Windows-Sysmon-Operational.evtx' > sysmon.xml
awk 'BEGIN{RS="</Event>"} /<EventID[^>]*>1/ {print $0"</Event>"}' sysmon.xml > sysmon_proccreate.xml
grep -i 'Everything.exe\|winrar' sysmon_proccreate.xml -n | sed -n '1,200p'

rg -i --line-number --hidden -e '\.pdf' smartscreen.xml all_events.xml ps_op.xml sysmon.xml 2>/dev/null | sed -n '1,200p'
rg -n "Ministry Of Defense Audit" -S .
rg -n "Board of directors Documents" -S .

grep -i "MEGAsyncSetup64.exe" SmartScreen.evtx.xml -A20 -B10 >MEGAsync_events.xml

grep -i "MEGAsyncSetup64.exe" smartscreen.xml -n -A20 -B10

grep -i "file_shredder_setup.exe" smartscreen.xml -n -A20 -B10


grep -i "everything.exe" smartscreen.xml -n -A20 -B10
