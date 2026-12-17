"""Built-in, offline content for the Documentation & Learning Center.

Guides describe how NEXORIS itself works (they are tested against the code by
tests/test_learning.py where they name UI elements or profiles). Exercises use
only local targets: a service on 127.0.0.1, a disk image built on the spot, or
a domain the reader controls.
"""

from __future__ import annotations

GUIDES: list[tuple[str, str]] = [
    ("Before any test: authorisation and scope", """
<p>Every workspace project starts with the paperwork. NEXORIS will not launch a scan, plan a technique against a
host, or collect OSINT for a domain that is not inside the project's recorded scope.</p>
<ol>
<li>Create the project with the <b>authorisation reference</b> (contract, statement of work or ticket number), who
authorised it, and the engagement window. Pentest and Red Team projects refuse to scan without a reference, and
outside the window.</li>
<li>On <b>Overview</b>, add each in-scope item: an IP address, a CIDR range, a host name, or a wildcard domain such as
<tt>*.example.com</tt>. Add exclusions with <i>Exclude</i>; exclusions always win.</li>
<li>Type a host into the <i>Check a target</i> field and press <b>Check</b> before you touch it.</li>
<li>Red Team only: record the signed <b>Rules of Engagement</b> on its tab. NEXORIS hashes the document and refuses to
produce an execution plan or import operation results when no RoE is valid today.</li>
</ol>
<p>Every refusal and every launch is written to the activity log, which ends up in the report's appendix.</p>
"""),
    ("Pentest workflow", """
<ol>
<li><b>Scans</b>: pick a profile. Each is labelled SAFE, ACTIVE or INTRUSIVE; read the command shown in the
confirmation before you launch. Scans run as your user, so nmap uses TCP connect scans; no root is involved.</li>
<li>Targets are checked against the scope first. A CIDR must lie entirely inside one in-scope range; excluded
addresses inside it are passed to nmap with <tt>--exclude</tt>.</li>
<li>When the scan ends, its output file is hashed and kept as evidence, and hosts, open ports and (for nuclei)
findings are imported. Out-of-scope hosts in imported files are skipped.</li>
<li><b>Assets</b> lists hosts and services; <b>Import scan results</b> also accepts Nmap XML, nuclei JSONL or WhatWeb
JSON produced elsewhere.</li>
<li><b>Findings</b>: write each issue with severity, CVSS 3.1 vector (the score is computed as you type), affected
asset, description, impact and remediation. Attach evidence to it.</li>
<li><b>Report</b> generates the PDF: authorisation, scope, testing activity, assets, findings, evidence register
(re-hashed while the report is built) and the activity log.</li>
</ol>
"""),
    ("Red Team workflow", """
<ol>
<li>Record the scope and the Rules of Engagement (see the first guide).</li>
<li><b>Campaigns</b>: create a campaign with an objective, for example <i>does the SOC detect discovery on
workstations?</i></li>
<li>Search the ATT&amp;CK browser by ID or name, optionally filtered by tactic, and add techniques. A target host must be
in scope.</li>
<li>If Atomic Red Team is installed (Tool Manager, <i>atomic-red-team</i>), select a technique row to list its atomic
tests and tick the ones to run. <b>Export Atomic plan</b> writes an Invoke-AtomicRedTeam script with prerequisites,
tests and cleanup. NEXORIS never runs it: the operator does, on the authorised hosts.</li>
<li>Record each outcome: executed, detected, prevented or skipped, with notes such as alert IDs. The coverage line
shows the detection rate of executed techniques.</li>
<li>With MITRE Caldera, <b>Import from Caldera</b> reads an operation's links over the REST API and records each
in-scope result as an executed technique.</li>
<li><b>Export Navigator layer</b> produces a layer file for the ATT&amp;CK Navigator, coloured by outcome.</li>
</ol>
"""),
    ("DFIR workflow", """
<ol>
<li><b>Evidence &amp; custody</b>: add each item. NEXORIS computes its SHA-256, keeps a read-only copy in the
case folder (untick this for large disk or memory images, which are then hashed in place) and opens a chain of
custody with an <i>acquired</i> event.</li>
<li>Record every transfer, seal or examination with <b>Add custody event</b>. Each event is hash-linked to the previous
one; editing or deleting an event breaks the chain, and <b>Verify all</b> reports it.</li>
<li><b>Analysis</b> runs a fixed set of tools on the verified copy: <tt>mmls</tt> (partition table), <tt>fsstat</tt>
(file system), <tt>fls</tt> + <tt>mactime</tt> (file system timeline), Volatility 3 plugins and ExifTool. The
evidence is re-hashed before each run, every output becomes an evidence item, and the source item gets an
<i>analyzed</i> custody event with the exact command.</li>
<li><b>Timeline</b> collects events from the file-system timeline and from imported Sleuth Kit or Plaso CSV files;
filter by path, message or source.</li>
<li>The report includes the evidence register, every chain of custody and the timeline.</li>
</ol>
"""),
    ("OSINT workflow", """
<p>Collect only from lawful, public sources, for an investigation you are authorised to carry out, and keep personal
data to what the investigation needs.</p>
<ol>
<li>Add the organisation's domains to the scope (for example <tt>example.com</tt> and <tt>*.example.com</tt>).</li>
<li><b>Collection</b>: <i>DNS records</i> queries public DNS for A, AAAA, MX, NS, TXT, SOA and CAA records.
<i>Certificate transparency</i> asks crt.sh for certificates issued to the domain and its subdomains.
<i>Subdomains</i> runs subfinder's passive sources if it is installed.</li>
<li>Each result is marked in scope or not. Results outside the scope are kept for completeness but not investigated
further.</li>
<li><b>Add in-scope hostnames to assets</b> carries discoveries into the asset list; <b>Export JSON + CSV</b> writes
both files and records them as evidence with their hashes.</li>
</ol>
"""),
]

EXERCISES: list[tuple[str, str]] = [
    ("1 · Scope and scan a local service", """
<p><b>Goal:</b> run a complete, authorised pentest cycle against a service on your own machine.</p>
<ol>
<li>In a terminal, start a throw-away web server: <tt>python3 -m http.server 8000 --bind 127.0.0.1</tt></li>
<li>Create a Pentest project <i>Local lab</i> with authorisation reference <i>SELF-1</i>, and add
<tt>127.0.0.1</tt> to the scope.</li>
<li>On <b>Scans</b>, enter <tt>10.0.0.1</tt> and launch. NEXORIS refuses: the target is not in scope.</li>
<li>Enter <tt>127.0.0.1</tt>, choose <i>Top 1000 TCP ports + service versions</i>, and launch. When it finishes, open
<b>Assets</b>: port 8000 is listed with its service.</li>
<li>Write a finding <i>Directory listing enabled</i> with vector
<tt>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N</tt>. The score should read 5.3 (Medium).</li>
<li>Generate the report and find your finding, the scan and the scope in it. Stop the web server.</li>
</ol>
"""),
    ("2 · Plan a detection exercise with ATT&CK", """
<p><b>Goal:</b> turn a detection question into an ATT&amp;CK-based plan and a Navigator layer.</p>
<ol>
<li>Create a Red Team project, add a lab range such as <tt>10.20.0.0/24</tt> to the scope and record an RoE
document (a signed PDF in real life; any file in the exercise).</li>
<li>Create the campaign <i>Discovery detection</i>. Add T1082 (System Information Discovery), T1016 (System Network
Configuration Discovery) and T1057 (Process Discovery) against a lab host.</li>
<li>Try adding T1082 against <tt>192.168.1.1</tt>: NEXORIS refuses, the host is out of scope.</li>
<li>Mark one technique <i>detected</i> and one <i>executed</i>; the coverage line shows a 50% detection rate.</li>
<li>Export the Navigator layer and open it in the ATT&amp;CK Navigator (Open Existing Layer → Upload from local).</li>
</ol>
"""),
    ("3 · Examine a disk image with a deleted file", """
<p><b>Goal:</b> follow evidence from intake to report, and find a deleted file in the timeline.</p>
<ol>
<li>Build a small image in a terminal (needs e2fsprogs and fdisk; no root):<br>
<tt>mkdir -p lab/home/alice &amp;&amp; echo notes &gt; lab/home/alice/notes.txt &amp;&amp;
head -c 4096 /dev/urandom &gt; lab/home/alice/exfil.zip</tt><br>
<tt>/usr/sbin/mkfs.ext4 -q -d lab part.img 6M &amp;&amp;
/usr/sbin/debugfs -w -R "rm /home/alice/exfil.zip" part.img</tt><br>
<tt>truncate -s 8M disk.img &amp;&amp; printf 'label: dos\\nstart=2048, type=83\\n' | /usr/sbin/sfdisk -q disk.img
&amp;&amp; dd if=part.img of=disk.img bs=512 seek=2048 conv=notrunc</tt></li>
<li>Create a DFIR case and add <tt>disk.img</tt> as evidence. Add a custody event <i>transferred</i>.</li>
<li>On <b>Analysis</b>, run <i>Partition table (mmls)</i>: the Linux partition starts at sector 2048.</li>
<li>Run <i>File system details</i> and <i>File system timeline</i> with sector offset 2048.</li>
<li>On <b>Timeline</b>, filter for <tt>exfil</tt>: the file is marked <i>(deleted)</i>.</li>
<li>Back on <b>Evidence &amp; custody</b>, select the image: its chain shows the acquisition, the transfer and each
analysis. Generate the report.</li>
</ol>
"""),
    ("4 · Map the public DNS of a domain you own", """
<p><b>Goal:</b> passive reconnaissance, kept to an authorised scope.</p>
<ol>
<li>Create an OSINT project for a domain you own or are authorised to research, and add it to the scope.</li>
<li>Collect <i>DNS records</i>. Compare the MX and TXT (SPF) records with what you expect.</li>
<li>Collect <i>Certificate transparency</i> and look for host names you did not know about.</li>
<li>Add the in-scope host names to assets, then export the results and check the export's hash under
<b>Evidence</b>.</li>
</ol>
"""),
]

# OWASP Top 10, 2021 edition (the final edition at the time of writing; newer editions are on owasp.org).
OWASP_TOP10_2021: list[tuple[str, str, str]] = [
    ("A01", "Broken Access Control", "Users act outside their permissions: IDOR, missing function-level checks, "
     "CORS misconfiguration, forced browsing."),
    ("A02", "Cryptographic Failures", "Sensitive data exposed through missing or weak cryptography: clear-text "
     "transport, weak algorithms, poor key management."),
    ("A03", "Injection", "Untrusted data interpreted as code or queries: SQL, OS command, LDAP injection, and "
     "cross-site scripting."),
    ("A04", "Insecure Design", "Missing or ineffective security controls at design level; fixed by threat modelling "
     "and secure design patterns, not by implementation alone."),
    ("A05", "Security Misconfiguration", "Default accounts, verbose errors, unnecessary features, missing hardening, "
     "XML external entities."),
    ("A06", "Vulnerable and Outdated Components", "Libraries, frameworks and platforms with known vulnerabilities or "
     "without support."),
    ("A07", "Identification and Authentication Failures", "Credential stuffing, weak passwords, broken session "
     "management, missing multi-factor authentication."),
    ("A08", "Software and Data Integrity Failures", "Unverified updates, insecure CI/CD pipelines, insecure "
     "deserialisation."),
    ("A09", "Security Logging and Monitoring Failures", "Attacks that go unnoticed because events are not logged, "
     "monitored or acted on."),
    ("A10", "Server-Side Request Forgery (SSRF)", "The server fetches a URL supplied by the user and reaches internal "
     "services."),
]
