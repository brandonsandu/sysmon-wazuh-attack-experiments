# Catching the Quiet Stuff: Tuning Sysmon and Running Three ATT&CK Experiments in My SIEM Lab

*By Brandon Sandu*

Hello, my name is **Brandon Sandu**, and I am currently a TripleTen student getting through the cybersecurity bootcamp. My interest in cybersecurity began when I first heard about hackathons and how fast individuals can turn a single idea into a hardware demo. I also fell in love with the vast world of cybersecurity and what it has to offer in terms of protecting your own data and learning about how workstations connect via the cloud. This intrigued me to learn more about how hardware and software intertwine and how both can be used as a vulnerability in order to get information out of the system or organization being attacked.

For this project, I worked in the TripleTen CloudShare environment and used a Windows domain controller in my SIEM lab (`ad01`) which was running Sysmon. It sent its logs to the `wazuh-siem` server, and I used the Blue-Team Workstation to view them. I made one change to the Sysmon configuration, then ran three small experiments based on MITRE ATT&CK techniques to see what the logs would catch and what they would miss. Along the way, I made some real mistakes, and I kept them in because that is where I learned the most. In the Final Thoughts, I'll share some things I learned and what I would recommend to people starting out.

---

## TL;DR

| Experiment | ATT&CK technique | What Sysmon saw | What Wazuh did |
| :--- | :--- | :--- | :--- |
| #1 | T1049 System Network Connections Discovery | Every command, with full command line and parent process | Rule 92031 fired on `net` and `net1` only, nothing for `netstat` or `tasklist` |
| #2 | T1030 Data Transfer Size Limits | Nothing on run 1, then 7 file-creation events after I added one rule | No alerts |
| #3 | T1025 Data from Removable Media | 2 process events and 10 file-creation events | Two process-creation alerts (Robocopy one is rule 67027, level 3), none for file creation |

> **The lesson in one line:** collecting a log and detecting the behavior are two different steps.

---

## 1. Setup: Expanding Sysmon Visibility on `ad01`

The Sysmon configuration on `ad01` was the community-maintained [SwiftOnSecurity `sysmon-config`](https://github.com/SwiftOnSecurity/sysmon-config) (version 74, dated 2021-07-08), loaded from `C:\Users\Administrator\Downloads\sysmonconfig-export.xml` and running under Sysmon v15.22. It already recorded process creation for the commands I used in Experiment #1. Its file-creation rule (Event ID 11) only logs certain folders, such as Downloads, Startup, and Public, and certain extensions, such as `.exe`, `.dll`, and `.bat`.

My modification adds one rule so Event ID 11 also records files created in the folder I use for Experiment #2, `C:\Temp\T1030\`. I made this change after the first run of that experiment exposed the gap.

### Procedure (replicable)

**Step 1. Find the active config file.** In an elevated PowerShell prompt, run `sysmon64.exe -c` and read the `Config file:` line near the top.

**Step 2. Back it up.**

```powershell
$p = "C:\Users\Administrator\Downloads\sysmonconfig-export.xml"
Copy-Item $p "$p.bak"
```

**Step 3. Find the FileCreate include rule.**

```powershell
Select-String -Path $p -Pattern '<FileCreate onmatch="include"'
```

In my file, it was line 549.

**Step 4. Add the rule.** Open the file with `notepad $p`, turn off Word Wrap (Format menu), press Ctrl+G, go to that line, and add the line below directly under `<FileCreate onmatch="include">`. Save the file.

```xml
<TargetFilename name="T1030" condition="contains">\Temp\T1030\</TargetFilename>
```

**Step 5. Confirm that it is the only change.**

```powershell
Compare-Object (Get-Content "$p.bak") (Get-Content $p)
```

![Compare-Object output showing the single added T1030 TargetFilename rule](images/01-setup-compare-object.png)

*The only difference from the backup is the new `T1030` rule.*

**Step 6. Validate and apply.**

```powershell
[xml](Get-Content $p -Raw) | Out-Null
sysmon64.exe -c $p
```

The first line prints nothing if the XML is valid. The second reports "Configuration file validated." and "Configuration updated."

![sysmon64.exe output reporting that the configuration file was validated and updated](images/02-setup-config-updated.png)

**Step 7. Confirm that Sysmon logged the change.**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=16} -MaxEvents 1 | Format-List TimeCreated, Message
```

![Sysmon Event ID 16 showing the configuration state changed and the new configuration file hash](images/03-setup-event16.png)

*Event ID 16 recorded the change at 3:19:11 PM with a new configuration hash (`D8201FB5…`, replacing `4E93C066…`).*

Wazuh was already collecting the Sysmon Operational channel from `ad01` (Sysmon events were showing up in Wazuh during Experiment #1), so no agent change was needed.

> **My mistake:** When I first tried to read the active rules with `sysmon64.exe -c | Select-String -Pattern "FileCreate"`, the search returned nothing. Sysmon prints that output on the error stream, so I merged it with `2>&1`. I then saved it with `Out-File`, and the file came out as spaced-out text that my searches could not match. The fix was to stop searching the dump and search the original XML config file directly, where the `FileCreate` rules were easy to find.

![Beginning of the saved sysmon -c dump showing the config file path, version, and spaced-out characters](images/04-setup-mistake-dump.png)

*The start of the dump: it shows the config file path and Sysmon version, and the spaced-out text that made it unsearchable.*

---

## 2. Experiment #1: T1049, System Network Connections Discovery

I chose this experiment to see how much an attacker can learn about a machine using only built-in Windows commands. After getting a shell, one of the first moves is to look around: which services are listening, who is connected, and which process owns each connection. That information shows what the machine does and where to go next, with no extra tools.

I ran these commands on my domain controller (`ad01`), where the answers are especially valuable, then checked whether Sysmon, Windows event logs, and Wazuh recorded the activity. Every command here is a legitimate Windows utility, so catching it depends on good logging and knowing which behavior to watch for, not on spotting malware.

**What I ran:** In an elevated Command Prompt on `ad01`, I ran `netstat -ano`, `tasklist` lookups for PIDs 648 and 780, `net use`, and `net sessions`. I ran the sequence twice, because I enabled process auditing partway through (see my mistake below).

### Procedure

1. Check that process auditing is on with `auditpol /get /subcategory:"Process Creation"`. If it says "No Auditing," enable it with `auditpol /set /subcategory:"Process Creation" /success:enable`. Confirm Sysmon is running with `sc query Sysmon64`.
2. Note the start time with `time /t`.
3. Run `netstat -ano` and read the Local Address, Foreign Address, State, and PID columns.
4. Turn PIDs from your own output into names with `tasklist /FI "PID eq 648"` and `tasklist /SVC /FI "PID eq 780"`. Use a real number, never a `<PID>` placeholder.
5. Run `net use` to list mapped network resources.
6. Run `net sessions` (elevated prompt required) to list inbound SMB sessions.
7. In PowerShell, search the Security log for Event 4688 and the `Microsoft-Windows-Sysmon/Operational` log for Event ID 1, filtering on `netstat`, `net.exe`, `net1.exe`, and `tasklist`.
8. In Wazuh Discover (`wazuh-alerts-*`), set an absolute time range around the test and search for the same executables with `data.win.eventdata.parentImage:*cmd.exe`. That filter removes the Wazuh agent's own background activity.

### Results

`netstat -ano` listed every listening port and active connection with its owning process ID. The listening services (Kerberos, LDAP, DNS, SMB, RDP, WinRM) identified the machine as a domain controller, and ESTABLISHED entries showed an RDP session, a WinRM session, and the Wazuh agent's connection to the manager on port 1514.

![netstat -ano output showing LISTENING and ESTABLISHED connections with the owning process ID in the last column](images/05-exp1-netstat.png)

`tasklist` turned the IDs into names: PID 648 was `lsass.exe` (Kerberos and LDAP), and PID 780 was `svchost.exe` hosting `TermService` (Remote Desktop).

![tasklist lookups showing lsass.exe for PID 648 and svchost.exe hosting TermService for PID 780](images/06-exp1-tasklist.png)

`net use` and `net sessions` both returned "There are no entries in the list." `net sessions` only reports inbound SMB sessions, while the connections I had seen were RDP and WinRM, so each command shows a different slice of the machine's activity.

![net use and net sessions in an elevated Command Prompt, both returning no entries](images/07-exp1-net-use-sessions.png)

### What the logs captured

Sysmon Event ID 1 recorded every command with its full command line, user, High integrity level, and parent process (`cmd.exe`). It also showed `net.exe` spawning `net1.exe`, a parent-child pattern defenders can alert on. Security Event 4688 recorded the commands I ran after enabling process creation auditing, including the command line.

![Sysmon Event ID 1 for net1.exe launched by net.exe, showing the command line, High integrity level, and parent process](images/08-exp1-sysmon-event1.png)

*Sysmon Event ID 1 for `net1.exe`, spawned by `net.exe` (parent command line: `net  sessions`), running at High integrity.*

![Security Event 4688 for netstat.exe with the process command line netstat -ano and creator process cmd.exe](images/09-exp1-event4688.png)

*Security Event 4688 for `NETSTAT.EXE`, created by `cmd.exe`, with the command line captured (`netstat -ano`). The account SID and domain are masked.*

### What Wazuh did

Wazuh collected the Sysmon events from `ad01` about a second after they were generated. My `net use` and `net sessions` commands, plus the `net1.exe` process that `net sessions` launches, triggered rule 92031 six times, "Discovery activity executed" (level 3), which Wazuh mapped to MITRE ATT&CK T1087 (Account Discovery).

`netstat` and `tasklist` appeared in Sysmon and Event Viewer but did not generate any Wazuh alert, because the default discovery rule only matches `net.exe`. Collecting a log and detecting the behavior are separate steps, and catching `netstat` would take a custom rule.

![Wazuh Discover table of six rule 92031 alerts for net use, net sessions, and net1 sessions, all level 3](images/10-exp1-wazuh-rule92031.png)

*Rule 92031 ("Discovery activity executed", level 3) fired six times: four `net.exe` events (`net use` and `net sessions`, each run twice) and two `net1.exe` events launched by `net sessions`.*

![Wazuh Discover search returning no results for netstat.exe and tasklist.exe](images/11-exp1-wazuh-no-results.png)

*Search `agent.name:"ad01" and data.win.eventdata.originalFileName:("netstat.exe" or "tasklist.exe")` over Dec 15, 00:00 to 00:30, which covers the whole test. No alerts were returned.*

> **My mistake:** Partway through, I checked `auditpol` and found Process Creation set to "No Auditing," so Windows had not logged Event 4688 for my earlier commands, even though Sysmon had caught them all. I had assumed the Security log was recording. After enabling Success auditing, I reran the commands and the 4688 events appeared. I also ran `tasklist /FI "PID eq <PID>"` with the literal placeholder, and later pasted two commands onto one line. Sysmon logged both mistakes as faithfully as the real commands. The lesson: verify that each log source is on before an experiment, not after.

![auditpol output showing Process Creation auditing set to Success](images/12-exp1-auditpol.png)

*After the fix: Process Creation auditing set to Success.*

**Why it matters:** `netstat -ano` demonstrates T1049 directly: in one command, it exposed the machine's listening services, its active remote connections, and the process behind each one. `net use` and `net sessions` are also listed under the technique, though both returned empty here.

---

## 3. Experiment #2: T1030, Data Transfer Size Limits

Attackers who steal data often break it into small pieces so that no single transfer looks big enough to trigger an alert. MITRE calls this Data Transfer Size Limits (T1030). For this experiment, I ran the same pattern locally on `ad01`: create a 25 MB file, split it into five 5 MB chunks, and rebuild it. Nothing left the machine, so this shows only the splitting step of the technique, not an actual network transfer. What I wanted to learn was whether Sysmon and Wazuh would see it.

**What I ran (PowerShell, as Administrator):** I created a 25,000,000-byte random file `C:\Temp\T1030\T1030_random.bin`, cut it into five 5,000,000-byte pieces named `chunk_0` to `chunk_4`, joined the pieces into `rebuilt.bin`, and compared SHA-256 hashes of the original and rebuilt files.

### Run 1 (before changing anything)

Run 1 started at 2:55:24 PM and finished at 2:59:08 PM. The five chunks were exactly 5,000,000 bytes each, and the rebuilt file was 25,000,000 bytes.

![Directory listing of the original file, five 5,000,000-byte chunks, and the rebuilt file](images/13-exp2-run1-listing.png)

*Run 1: the original file, five chunks, and the rebuilt file.*

![Matching SHA-256 hashes for the original and rebuilt files in run 1](images/14-exp2-run1-hashes.png)

*Run 1: the hashes match (`F85EC01E…7B980E3`), so the file was rebuilt perfectly.*

Then I looked for the activity in Sysmon (Event ID 11, file created). The only event was a PowerShell policy-test `.ps1` file at 2:55:15 PM. None of my `.bin` files appeared.

![Sysmon Event ID 11 query showing only a PowerShell temp script and none of the T1030 files](images/15-exp2-run1-eid11.png)

*Run 1: Sysmon logged no file-creation events for `C:\Temp\T1030`.*

**Why it was missing:** I searched the Sysmon config file for `.bin` and `\Temp\`. The community config has no `.bin` rule and no rule for `C:\Temp`, so Sysmon was working as configured. It just wasn't told to watch that folder.

![Select-String results on the Sysmon XML showing no .bin rule](images/16-exp2-no-bin-rule.png)

*The config contains no `.bin` rule and no rule covering my test folder.*

**The fix:** I added one rule to the Sysmon config, as described in the Setup section (applied at 3:19:11 PM). I did not change anything else in the community file.

### Run 2 (after the fix)

I repeated the same commands from 3:20:52 PM to 3:23:17 PM.

![Directory listing for run 2](images/17-exp2-run2-listing.png)

*Run 2: the same file layout.*

![Matching SHA-256 hashes for the original and rebuilt files in run 2](images/18-exp2-run2-hashes.png)

*Run 2: the hashes match again (`36F18E22…CD68DBA`).*

This time Sysmon logged seven Event ID 11 events: `T1030_random.bin` at 3:22:26 PM, the five chunks at 3:22:51 PM, and `rebuilt.bin` at 3:23:16 PM.

![Sysmon Event ID 11 results listing seven file-creation events for the T1030 files](images/19-exp2-run2-eid11.png)

*Run 2: all seven file creations were recorded by Sysmon.*

### What Wazuh did

Nothing. I searched Wazuh Discover for `*T1030*` and for `data.win.system.eventID:11` over 15:00 to 15:30 on Dec 15, which covers the run. Both searches returned no results. The `wazuh-alerts-*` index only holds events that matched a detection rule, so the data was collected by Sysmon but no default Wazuh rule turned it into an alert.

![Wazuh Discover search for T1030 with no results](images/20-exp2-wazuh-t1030.png)

*Wazuh: no alerts matching `*T1030*`.*

![Wazuh Discover search for Sysmon Event ID 11 with no results](images/21-exp2-wazuh-eid11.png)

*Wazuh: no Event ID 11 alerts in the run's time window.*

> **My mistake:** I expected Sysmon to log the file creations on the first run and assumed my config already covered them. It did not: the community config only logs file creation in certain folders and for certain extensions, and `.bin` files in `C:\Temp` fall outside both. I found this out only because the Event ID 11 query came back empty. I added a rule for the test folder and reran the experiment.

**Why it matters:** Sysmon only records what its config asks for, so a quiet log can mean "not watched" instead of "nothing happened." Even after Sysmon recorded the activity, Wazuh did not alert on it, so catching this technique would need a custom detection rule, for example, one that triggers on many same-size files created in a short time.

---

## 4. Experiment #3: T1025, Data from Removable Media

An attacker with access to a machine can search attached removable media, such as a USB drive, for files worth taking and copy them to a local folder before moving them out. MITRE calls this Data from Removable Media (T1025). `ad01` is a server with no USB port, so I simulated the drive: I mounted a virtual disk as `R:`, put fake files on it, and copied them to a staging folder with `robocopy`. I did not look at the Windows logs that record real USB devices being plugged in, so this experiment covers the copying step only. I wanted to see whether Sysmon and Wazuh would notice it.

**Step 1. Record the start time and check the drives (PowerShell, as Administrator).**

```powershell
$start = Get-Date; $start
Get-Volume | Select DriveLetter, FileSystemLabel, DriveType, Size
```

The start time was 3:40:46 PM. The only volumes were `C:` (fixed), a System Reserved partition, and `D:` (an empty CD-ROM drive), so there was no removable drive to use.

![Get-Volume output showing only a CD-ROM, a System Reserved partition and the C drive](images/22-exp3-volumes.png)

*No removable drive was present on `ad01`.*

**Step 2. Create the simulated USB drive.** I used `diskpart` to create a 100 MB virtual disk, attach it, format it as NTFS, and give it the letter `R:`.

```powershell
New-Item -ItemType Directory C:\Temp\T1025 -Force | Out-Null
$dp = @"
create vdisk file=C:\Temp\T1025\usbsim.vhd maximum=100 type=expandable
select vdisk file=C:\Temp\T1025\usbsim.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=USBSIM
assign letter=R
"@
Set-Content -Path C:\Temp\T1025\dp.txt -Value $dp -Encoding ASCII
diskpart /s C:\Temp\T1025\dp.txt
```

![DiskPart output reporting that the virtual disk was created, attached, partitioned, formatted and assigned a drive letter](images/23-exp3-diskpart.png)

*DiskPart created and mounted the virtual disk without errors.*

**Step 3. Put fake files on the drive.**

```powershell
1..5 | ForEach-Object { Set-Content "R:\confidential_$_.txt" "Fake record $_" }
New-Item R:\Projects -ItemType Directory | Out-Null
Set-Content R:\Projects\budget.csv "item,cost`nlaptop,900"
Get-ChildItem R:\ -Recurse
```

![Directory listing of R: showing five confidential text files and a Projects folder with budget.csv](images/24-exp3-listing.png)

*The simulated drive holds five small text files and one CSV, all created at 3:42 PM.*

**Step 4. Collect the files (the T1025 behavior).** I copied everything from the drive into a staging folder.

```powershell
robocopy R:\ C:\Users\Public\T1025 /E
```

Robocopy ran at 3:43:06 PM and copied 6 of 7 items (97 bytes). The one failure was `System Volume Information\WPSettings.dat` (error 2), a protected system folder that exists on every NTFS volume. The five text files and `budget.csv` were all copied correctly.

### What the logs captured

Sysmon recorded the process activity (Event ID 1): `diskpart.exe` at 3:41:47 PM and `Robocopy.exe` at 3:43:06 PM, both launched from PowerShell, with their full command lines.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$start} | Where-Object { $_.Message -match 'robocopy|diskpart' } | Select-Object TimeCreated, @{n='CommandLine';e={[regex]::Match($_.Message,'(?m)^\s*CommandLine: (.+)').Groups[1].Value.Trim()}} | Format-Table -AutoSize -Wrap
```

![Sysmon Event ID 1 results listing the Robocopy and diskpart command lines](images/25-exp3-sysmon-event1.png)

*Sysmon captured both commands, including the `R:\` source and the staging folder in the robocopy command line.*

Sysmon also recorded ten file-creation events (Event ID 11): nine from `Robocopy.exe` in `C:\Users\Public\T1025` and one from `vds.exe` creating `usbsim.vhd`.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=11;StartTime=$start} | Where-Object { $_.Message -match 'T1025' } | Select-Object TimeCreated, @{n='Process';e={[regex]::Match($_.Message,'Image: (.+)').Groups[1].Value.Trim()}}, @{n='Target';e={[regex]::Match($_.Message,'TargetFilename: (.+)').Groups[1].Value.Trim()}} | Format-Table -AutoSize -Wrap
```

![Sysmon Event ID 11 results listing nine Robocopy file creations and one vds.exe creation of usbsim.vhd](images/26-exp3-sysmon-event11.png)

*Every copied file shows up as a file-creation event, along with the virtual disk file itself.*

Unlike Experiment #2, I did not have to change the Sysmon config this time. The robocopy events carry the rule name `Public`, which means they matched the community config's existing rule for `C:\Users\Public\`. Staging the files in a folder the config already watches is why they were logged.

### What Wazuh did

A search for `data.win.eventdata.commandLine:*T1025*` between 15:30 and 16:00 returned two hits: `diskpart.exe` at 15:41:48 and `Robocopy.exe` at 15:43:07. They came from Windows Security process-creation events (Event 4688), not from Sysmon, so they exist because I turned on process-creation auditing in Experiment #1.

![Wazuh Discover showing two hits for the T1025 command-line search, with account details blacked out](images/27-exp3-wazuh-two-hits.png)

*Wazuh logged both commands as alerts. The account SID and domain name are blacked out.*

When I opened the Robocopy alert, the rule was 67027, "A process was created.", level 3. That is a generic rule for any new process, so Wazuh recorded the activity but did not flag it as suspicious. I did not check the rule on the diskpart alert.

![Wazuh alert fields showing rule 67027, A process was created, level 3](images/28-exp3-wazuh-rule.png)

*The rule behind the Robocopy alert: informational, level 3.*

A search for `data.win.system.eventID:11` over the same window returned no results, so Wazuh did not turn any of the Sysmon file-creation events into alerts. This matches Experiment #2.

![Wazuh Discover search for Sysmon Event ID 11 with no results](images/29-exp3-wazuh-eid11-none.png)

*No Wazuh alerts for Sysmon file-creation events.*

> **My mistake:** My first Wazuh search failed with a "Search Error" instead of returning results. I had typed new searches into the query box without clearing the old text, so it held several searches run together plus stray data, and Wazuh could not parse it. I cleared the box, ran one search at a time, and it worked. I only retook the screenshots after the query was clean, and the error shot is not part of the results here.

**Why it matters:** The copy from the drive was visible in two places, but only as plain process and file events. Sysmon recorded the full robocopy command line and every file it created, and Wazuh logged the process start under a generic rule. Nothing flagged it as a copy from removable media. Catching T1025 would need a custom rule, for example, one that alerts when `robocopy`, `xcopy`, or `copy` is run with a drive letter other than `C:` as the source.

---

## 5. Conclusion

The three experiments taught me the same lesson from different angles: a SIEM can only alert on what it is told to collect and what it has rules for.

- **Experiment #1 (T1049):** Sysmon caught the network-discovery commands right away, but Windows Security Event 4688 logged nothing until I turned on process-creation auditing, and Wazuh only alerted on the `net` commands, not on `netstat` or `tasklist`.
- **Experiment #2 (T1030):** Sysmon missed my split files on the first run because the community config did not watch that folder. After I added one rule, Sysmon logged all seven file creations, but Wazuh still raised no alert.
- **Experiment #3 (T1025):** The copy from a simulated USB drive was visible in Sysmon and Wazuh, but only as ordinary process and file events under a generic level 3 rule.

The takeaway for me is that collecting logs is only the first step. The next steps are checking that the config covers what you care about, and writing custom rules so the data turns into alerts. If I continue this lab, I would write Wazuh rules for the Sysmon file-creation events and for copying from a non-system drive letter.

---

## 6. Final Thoughts

**The coolest thing I learned:** How to use Sysmon and Wazuh. Before this lab, I had no idea a computer could keep such a detailed record of what happens on it. Seeing the exact command line, the parent process, and the timestamp for a single `robocopy` command made the idea of "logging" feel real.

**Advice to a newbie:** Write down your times and keep at it. Noting when I started and finished each run is what let me find my events in the logs, and it helped me catch that the server's clock is three hours ahead of mine. Some things will not work the first time, and keeping at it is how I found each problem.

**Favorite external resource:** [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) from Red Canary. It is a free, open-source library of small tests, each mapped to a MITRE ATT&CK technique. It helped me the most because it showed me how to approach a technique: pick one, run a small safe test, and then check what the logs show.

**Thank you:** Thank you to Rick Rhaburn for helping me with my initial proposal, and to Sergio Solan for keeping me focused on this project.

---

## References

- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), Microsoft Sysinternals. Documentation for the tool and what each event ID records.
- [SwiftOnSecurity `sysmon-config`](https://github.com/SwiftOnSecurity/sysmon-config), SwiftOnSecurity. The community Sysmon configuration running on `ad01`.
- [T1049: System Network Connections Discovery](https://attack.mitre.org/techniques/T1049/), MITRE ATT&CK, The MITRE Corporation.
- [T1030: Data Transfer Size Limits](https://attack.mitre.org/techniques/T1030/), MITRE ATT&CK, The MITRE Corporation.
- [T1025: Data from Removable Media](https://attack.mitre.org/techniques/T1025/), MITRE ATT&CK, The MITRE Corporation.
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), Red Canary. A library of small tests mapped to ATT&CK techniques.
- [Wazuh documentation](https://documentation.wazuh.com/), Wazuh Inc. Reference for the SIEM and its Windows event collection.
