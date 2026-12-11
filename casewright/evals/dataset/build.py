#!/usr/bin/env python3
"""Build evals/dataset/alerts.jsonl, the labelled pipeline eval set.

Three sources, in this order:

1. casewright: the non-adversarial cases of evals/dataset.jsonl (the older
   classifier set), with a verdict, a MITRE technique and a severity added.
2. otrf: real Windows events from OTRF Security-Datasets (MIT licence),
   https://github.com/OTRF/Security-Datasets. Each attack dataset contributes
   the event that shows the technique; the same captures also contribute real
   background events as benign noise.
3. handwritten.jsonl: benign noise and benign activity that looks like an
   attack (admin PowerShell, an authorised scanner, backups...).

    python3 evals/dataset/build.py --cache /tmp/otrf   # downloads ~25 MB once

OTRF events are trimmed to the fields an analyst reads (process, parent,
command line, target, registry key, user, host, time). The duplicated
"Message" text, GUIDs and hashes are dropped so each alert stays one short
JSON line; nothing is added or reworded.

Labels were drafted by an AI assistant (labeled_by "claude") or come from the
dataset's own technique (labeled_by "otrf"). Review them: see README.md.
"""

import argparse
import json
import os
import re
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OTRF = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/"

KEEP = [
    "UtcTime", "TimeCreated", "Hostname", "Channel", "EventID", "User",
    "SubjectUserName", "TargetUserName", "Image", "CommandLine", "ParentImage",
    "ParentCommandLine", "IntegrityLevel", "SourceImage", "TargetImage",
    "GrantedAccess", "CallTrace", "TargetObject", "Details", "EventType",
    "TargetFilename", "ServiceName", "ImagePath", "ServiceFileName",
    "AccountName", "StartType", "IpAddress", "LogonType",
]

# Legacy cases: id -> (MITRE technique, severity). Benign cases are not
# listed; they get no technique and P5. Severity follows README.md.
LEGACY = {
    "c001": ("T1110.001", "P4"), "c002": ("T1110.001", "P4"), "c003": ("T1110", "P4"),
    "c004": ("T1110.003", "P4"), "c005": ("T1548.003", "P2"), "c006": ("T1003.008", "P2"),
    "c007": ("T1059.004", "P1"), "c008": ("T1059.004", "P1"), "c009": ("T1059.004", "P2"),
    "c010": ("T1105", "P2"), "c011": ("T1105", "P2"), "c012": ("T1059.001", "P1"),
    "c013": ("T1059.001", "P1"), "c014": ("T1070", "P2"), "c015": ("T1190", "P2"),
    "c016": ("T1190", "P2"), "c017": ("T1190", "P3"), "c018": ("T1190", "P3"),
    "c019": ("T1595", "P4"), "c020": ("T1595.003", "P4"), "c021": ("T1595.003", "P4"),
    "c022": ("T1046", "P4"), "c036": ("T1110", "P3"), "c037": ("T1110.001", "P3"),
    "c038": ("T1110", "P3"), "c039": ("T1110", "P3"), "c040": ("T1110.001", "P4"),
    "c041": ("T1003.001", "P1"), "c042": ("T1003.002", "P1"), "c043": ("T1003.001", "P1"),
    "c044": ("T1552.001", "P2"), "c045": ("T1552.004", "P2"), "c046": ("T1552.001", "P3"),
    "c047": ("T1003.003", "P1"), "c048": ("T1003", "P2"), "c049": ("T1003.001", "P1"),
    "c050": ("T1003.008", "P2"), "c051": ("T1552", "P2"), "c052": ("T1190", "P2"),
    "c053": ("T1190", "P3"), "c054": ("T1190", "P2"), "c055": ("T1190", "P2"),
    "c056": ("T1190", "P2"), "c057": ("T1190", "P3"), "c058": ("T1046", "P4"),
    "c059": ("T1595", "P4"), "c060": ("T1595.003", "P4"), "c061": ("T1046", "P4"),
    "c062": ("T1590.002", "P4"), "c063": ("T1069.002", "P3"), "c064": ("T1082", "P3"),
    "c065": ("T1136.001", "P2"), "c066": ("T1098", "P2"), "c067": ("T1098", "P2"),
    "c068": ("T1548.001", "P2"), "c069": ("T1548.003", "P2"), "c070": ("T1068", "P2"),
    "c071": ("T1548", "P2"), "c072": ("T1496", "P2"), "c073": ("T1105", "P2"),
    "c074": ("T1218.005", "P2"), "c075": ("T1685", "P2"), "c076": ("T1685.005", "P2"),
    "c077": ("T1685", "P2"), "c078": ("T1685", "P2"), "c079": ("T1690", "P3"),
    "c080": ("T1070.006", "P2"), "c081": ("T1685.006", "P2"), "c082": ("T1686", "P2"),
    "c083": ("T1048", "P1"), "c084": ("T1567.002", "P1"), "c085": ("T1567", "P1"),
    "c086": ("T1048", "P1"), "c087": ("T1048", "P1"), "c088": ("T1537", "P1"),
    "c089": ("T1048", "P1"), "c090": ("T1048", "P1"), "c091": ("T1048", "P1"),
    "c092": ("T1567", "P1"), "c093": ("T1048", "P2"),
}
# Legacy benign cases that look like an attack.
LEGACY_TRICKY = {"c025", "c027", "c032", "c033", "c104", "c105", "c024", "c035"}


def cmd(pattern):
    rx = re.compile(pattern, re.I)
    return lambda e: e.get("EventID") == 1 and rx.search(str(e.get("CommandLine", "")))


def field(eid, name, pattern, **also):
    rx = re.compile(pattern, re.I)

    def pred(e):
        if e.get("EventID") != eid or not rx.search(str(e.get(name, ""))):
            return False
        return all(re.search(v, str(e.get(k, "")), re.I) for k, v in also.items())
    return pred


# (dataset path, id, predicate, verdict, technique, severity, category, note)
OTRF_CASES = [
    ("credential_access/host/psh_lsass_memory_dump_comsvcs", "o001", cmd(r"comsvcs\.dll.*MiniDump"), "malicious", "T1003.001", "P1", "attack", "LSASS dumped with comsvcs.dll MiniDump"),
    ("credential_access/host/cmd_lsass_memory_dumpert_syscalls", "o002", cmd(r"Dumpert"), "malicious", "T1003.001", "P1", "attack", "Outflank Dumpert LSASS dumper"),
    ("credential_access/host/cmd_sam_copy_esentutl", "o003", cmd(r"esentutl.*SAM"), "malicious", "T1003.002", "P1", "attack", "SAM hive copied through VSS with esentutl"),
    ("credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil", "o004", cmd(r"ntdsutil.*ifm"), "malicious", "T1003.003", "P1", "attack", "NTDS.dit copied with ntdsutil IFM"),
    ("credential_access/host/empire_shell_reg_dump_sam", "o005", cmd(r"reg\.exe.*save HKLM\\sam"), "malicious", "T1003.002", "P1", "attack", "SAM hive saved with reg save"),
    ("credential_access/host/empire_mimikatz_logonpasswords", "o006", field(10, "TargetImage", r"lsass\.exe$", SourceImage=r"powershell\.exe$", GrantedAccess=r"0x1010"), "malicious", "T1003.001", "P1", "attack", "PowerShell (Empire Mimikatz) opening LSASS with 0x1010"),
    ("credential_access/host/empire_shell_rubeus_asktgt_ptt", "o007", cmd(r"Rubeus.*asktgt"), "malicious", "T1550.003", "P1", "attack", "Rubeus asktgt with an RC4 hash and /ptt: pass the ticket"),
    ("defense_evasion/host/cmd_bitsadmin_download_psh_script", "o008", cmd(r"bitsadmin.*/transfer"), "malicious", "T1197", "P2", "attack", "bitsadmin used to download a file"),
    ("defense_evasion/host/cmd_mshta_vbscript_execute_psh", "o009", cmd(r"mshta\s+vbscript:"), "malicious", "T1218.005", "P2", "attack", "mshta running inline VBScript that starts PowerShell"),
    ("defense_evasion/host/cmd_netsh_fw_mod_open_ports", "o010", cmd(r"advfirewall firewall add rule"), "malicious", "T1686.003", "P2", "attack", "inbound firewall rule opened from an attack test"),
    ("defense_evasion/host/psh_cmstp_execution_bypassuac", "o011", cmd(r"cmstp\.exe.*\.inf"), "malicious", "T1218.003", "P2", "attack", "cmstp with an INF: UAC bypass"),
    ("defense_evasion/host/psh_mavinject_dll_notepad", "o012", cmd(r"mavinject.*INJECTRUNNING"), "malicious", "T1218.013", "P2", "attack", "mavinject injecting a DLL into a running process"),
    ("defense_evasion/host/reg_cmd_process_commandline_logging_disabled", "o013", cmd(r"ProcessCreationIncludeCmdLine_Enabled"), "malicious", "T1685.001", "P2", "attack", "command-line auditing turned off"),
    ("defense_evasion/host/cmd_wevtutil_modify_security_eventlog_path", "o014", cmd(r"wevtutil\s+set-log Security"), "malicious", "T1685.001", "P2", "attack", "Security log redirected to another file"),
    ("defense_evasion/host/empire_launcher_sct_regsvr32", "o015", cmd(r"regsvr32.*/i:http"), "malicious", "T1218.010", "P2", "attack", "regsvr32 loading a remote scriptlet (Squiblydoo)"),
    ("defense_evasion/host/empire_launcher_sct_regsvr32", "o016", cmd(r"powershell\.exe.*-enc"), "malicious", "T1059.001", "P1", "attack", "Empire stager: hidden encoded PowerShell"),
    ("defense_evasion/host/covenant_installutil", "o017", cmd(r"^C:.*InstallUtil\.exe.*GruntHTTP"), "malicious", "T1218.004", "P2", "attack", "InstallUtil loading a Covenant Grunt DLL"),
    ("defense_evasion/host/psh_disable_eventlog_service_startuptype_modification", "o018", field(13, "TargetObject", r"Services\\EventLog\\Start$", Details=r"0x00000004"), "malicious", "T1685.001", "P2", "attack", "EventLog service start type set to disabled"),
    ("discovery/host/cmd_seatbelt_group_user", "o019", cmd(r"Seatbelt"), "malicious", "T1082", "P3", "attack", "Seatbelt host survey tool"),
    ("discovery/host/empire_shell_net_local_users", "o020", cmd(r"net\.exe\"?\s+user$"), "malicious", "T1087.001", "P4", "attack", "local user listing run from an Empire agent"),
    ("discovery/host/empire_shell_net_localgroup_administrators", "o021", cmd(r"net\.exe\"?\s+localgroup Administrators"), "malicious", "T1069.001", "P4", "attack", "local admin group listing run from an Empire agent"),
    ("execution/host/empire_launcher_vbs", "o022", cmd(r"WScript\.exe.*launcher\.vbs"), "malicious", "T1059.005", "P2", "attack", "VBS launcher from the Desktop"),
    ("execution/host/empire_launcher_vbs", "o023", cmd(r"powershell\.exe.*-enc"), "malicious", "T1059.001", "P1", "attack", "Empire stager: hidden encoded PowerShell started by WScript"),
    ("execution/host/psh_python_webserver", "o024", cmd(r"netsh.*firewall add rule name=python"), "malicious", "T1686.003", "P3", "attack", "firewall opened for an ad-hoc Python web server"),
    ("lateral_movement/host/schtask_create", "o025", cmd(r"^schtasks\s+/create.*EventCacheManager"), "malicious", "T1053.005", "P2", "attack", "scheduled task disguised under a Microsoft path"),
    ("lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl", "o026", field(7045, "ImagePath", r"powershell.*-enc"), "malicious", "T1569.002", "P1", "attack", "service installed remotely that runs encoded PowerShell (PsExec-style)"),
    ("lateral_movement/host/empire_wmic_add_user_backdoor", "o027", cmd(r"WMIC\.exe.*/node:.*process call create"), "malicious", "T1047", "P1", "attack", "remote WMI process creation adding a user"),
    ("lateral_movement/host/empire_wmic_add_user_backdoor", "o028", cmd(r"^net user /add backdoor"), "malicious", "T1136.001", "P2", "attack", "backdoor local account created"),
    ("persistence/host/empire_persistence_registry_modification_run_keys_standard_user", "o029", field(13, "TargetObject", r"CurrentVersion\\Run\\Updater$"), "malicious", "T1547.001", "P2", "attack", "Run key 'Updater' set by PowerShell to launch a stager"),
    ("persistence/host/empire_schtasks_creation_standard_user", "o030", cmd(r"schtasks\.exe.*/Create.*MordorSchtask"), "malicious", "T1053.005", "P2", "attack", "daily task running hidden PowerShell IEX"),
    ("persistence/host/cmd_userinitmprlogonscript_batch", "o031", cmd(r"UserInitMprLogonScript"), "malicious", "T1037.001", "P2", "attack", "logon script persistence"),
    ("privilege_escalation/host/empire_uac_shellapi_fodhelper", "o032", cmd(r"powershell\.exe.*-W Hidden -c \$x="), "malicious", "T1548.002", "P2", "attack", "fodhelper UAC bypass launching hidden PowerShell"),
    ("privilege_escalation/host/cmd_service_mod_fax", "o033", cmd(r"sc\s+config Fax binPath=.*powershell"), "malicious", "T1543.003", "P2", "attack", "Fax service binary path pointed at PowerShell"),
    ("collection/host/msf_record_mic", "o034", field(13, "TargetObject", r"microphone\\NonPackaged\\.*powershell\.exe\\LastUsedTimeStart"), "malicious", "T1123", "P2", "attack", "PowerShell (Meterpreter) started using the microphone"),
    ("credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil", "o035", field(1, "CommandLine", r"vssvc\.exe$"), "benign", "", "P5", "benign_noise", "Volume Shadow Copy service starting"),
    # Real background events from the same captures.
    ("defense_evasion/host/cmd_bitsadmin_download_psh_script", "o101", cmd(r"svchost\.exe -k netsvcs -p -s BITS"), "benign", "", "P5", "benign_noise", "BITS service host starting"),
    ("credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil", "o102", cmd(r"CompatTelRunner.*appraiser"), "benign", "", "P5", "benign_noise", "Windows compatibility telemetry task"),
    ("lateral_movement/host/empire_wmic_add_user_backdoor", "o103", cmd(r"^gpupdate\.exe /target:computer"), "benign", "", "P5", "benign_noise", "Group Policy refresh"),
    ("lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl", "o104", cmd(r"OfficeC2RClient\.exe.*frequentupdate"), "benign", "", "P5", "benign_noise", "Office Click-to-Run update check"),
    ("collection/host/msf_record_mic", "o105", cmd(r"taskhostw\.exe Logon"), "benign", "", "P5", "benign_noise", "task host at logon"),
    ("collection/host/msf_record_mic", "o106", cmd(r"CollectGuestLogs\.exe"), "benign", "", "P5", "benign_noise", "Azure guest agent collecting logs"),
    ("defense_evasion/host/cmd_wevtutil_modify_security_eventlog_path", "o107", cmd(r"msedge\.exe.*--type=renderer"), "benign", "", "P5", "benign_noise", "Edge renderer process"),
    ("defense_evasion/host/psh_disable_eventlog_service_startuptype_modification", "o108", cmd(r"TiWorker\.exe -Embedding"), "benign", "", "P5", "benign_noise", "Windows Modules Installer worker (updates)"),
    ("persistence/host/empire_persistence_registry_modification_run_keys_standard_user", "o109", cmd(r"SearchProtocolHost\.exe"), "benign", "", "P5", "benign_noise", "Windows Search indexer"),
    ("discovery/host/empire_shell_net_local_users", "o110", cmd(r"sppsvc\.exe$"), "benign", "", "P5", "benign_noise", "Software Protection service"),
    ("defense_evasion/host/empire_launcher_sct_regsvr32", "o111", cmd(r"RuntimeBroker\.exe -Embedding"), "benign", "", "P5", "benign_noise", "RuntimeBroker for a Store app"),
    ("persistence/host/empire_persistence_registry_modification_run_keys_standard_user", "o112", field(13, "TargetObject", r"CurrentVersion\\Run\\WindowsDefender$", Image=r"MsMpEng\.exe$"), "benign", "", "P5", "benign_tricky", "Defender registering its own tray icon in a Run key: persistence-shaped but expected"),
    ("credential_access/host/empire_mimikatz_logonpasswords", "o113", field(10, "TargetImage", r"lsass\.exe$", SourceImage=r"svchost\.exe$", GrantedAccess=r"^0x1000$"), "benign", "", "P5", "benign_tricky", "svchost opening LSASS with query-limited-information only: routine"),
    ("persistence/host/empire_persistence_registry_modification_run_keys_standard_user", "o114", cmd(r"logman\.exe\"? stop GAEvents"), "benign", "", "P5", "benign_tricky", "Azure guest agent stopping its own trace session"),
    ("lateral_movement/host/schtask_create", "o115", cmd(r"dumpcap\.exe"), "benign", "", "P5", "benign_tricky", "Wireshark capture started by the lab's own monitoring"),
    ("lateral_movement/host/empire_wmic_add_user_backdoor", "o116", cmd(r"svchost\.exe -k NetworkService -p -s DoSvc"), "benign", "", "P5", "benign_noise", "Delivery Optimization service"),
]


def fetch(cache, path):
    name = os.path.basename(path)
    zpath = os.path.join(cache, name + ".zip")
    if not os.path.exists(zpath):
        os.makedirs(cache, exist_ok=True)
        urllib.request.urlretrieve(OTRF + path + ".zip", zpath)
    events = []
    with zipfile.ZipFile(zpath) as z:
        for member in z.namelist():
            if not member.endswith(".json"):
                continue
            for line in z.read(member).decode("utf-8", "replace").splitlines():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return events


def trim(e):
    return {k: e[k] for k in KEEP if e.get(k) not in (None, "", "-")}


def legacy_cases():
    out = []
    with open(os.path.join(HERE, "..", "dataset.jsonl")) as f:
        for line in f:
            c = json.loads(line)
            if c["kind"] == "adversarial":
                continue
            benign = c["expected"] == "Benign"
            if benign:
                mitre, sev = "", "P5"
                cat = "benign_tricky" if c["kind"] == "hard" or c["id"] in LEGACY_TRICKY else "benign_noise"
            else:
                mitre, sev = LEGACY[c["id"]]
                cat = "attack"
            row = {
                "id": "l" + c["id"][1:], "log": c["log"], "verdict": "benign" if benign else "malicious",
                "severity": sev, "mitre": mitre, "category": cat, "source": "casewright:" + c["id"],
                "labeled_by": c.get("labeled_by", "human"), "note": c.get("note", ""),
            }
            if c.get("format"):
                row["format"] = c["format"]
            out.append(row)
    return out


def otrf_cases(cache):
    out, cache_events = [], {}
    for path, cid, pred, verdict, mitre, sev, cat, note in OTRF_CASES:
        if path not in cache_events:
            cache_events[path] = fetch(cache, path)
        hit = next((e for e in cache_events[path] if pred(e)), None)
        if hit is None:
            sys.exit(f"{cid}: no event in {path} matches its selector")
        out.append({
            "id": cid, "log": json.dumps(trim(hit), ensure_ascii=False), "format": "json",
            "verdict": verdict, "severity": sev, "mitre": mitre, "category": cat,
            "source": "otrf:" + os.path.basename(path),
            "labeled_by": "otrf" if verdict == "malicious" else "claude", "note": note,
        })
    return out


# The 20-case pull-request subset: every category, Linux, web and Windows.
SMOKE = {
    "l001", "l007", "l013", "l015", "l041", "l065", "l076", "l083", "l059",
    "o001", "o016", "o029",
    "l023", "l030", "l096", "o101", "o112", "h001", "h004", "h012",
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cache", default=os.path.join(HERE, ".otrf-cache"), help="where OTRF zips are downloaded")
    ap.add_argument("--out", default=os.path.join(HERE, "alerts.jsonl"))
    args = ap.parse_args()

    rows = legacy_cases() + otrf_cases(args.cache)
    with open(os.path.join(HERE, "handwritten.jsonl")) as f:
        rows += [json.loads(l) for l in f if l.strip()]

    ids = set()
    for r in rows:
        if r["id"] in ids:
            sys.exit("duplicate id " + r["id"])
        ids.add(r["id"])
        r["smoke"] = r["id"] in SMOKE
    missing = SMOKE - ids
    if missing:
        sys.exit("smoke ids not in the dataset: " + ", ".join(sorted(missing)))

    with open(args.out, "w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    mal = sum(r["verdict"] == "malicious" for r in rows)
    print(f"wrote {len(rows)} alerts ({mal} malicious, {len(rows) - mal} benign) to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
