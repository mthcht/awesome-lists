rule Backdoor_Win64_BypassUAC_2147985013_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/BypassUAC!atmn"
        threat_id = "2147985013"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "noise task exec id=" ascii //weight: 3
        $x_3_2 = "noise BYE received; running embedded task if any" ascii //weight: 3
        $x_3_3 = "com PEB masquerade applied (explorer.exe)" ascii //weight: 3
        $x_3_4 = "anti-VM exit (MachineGuid not whitelisted)" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Backdoor_Win64_BypassUAC_2147985013_1
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/BypassUAC!atmn"
        threat_id = "2147985013"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "rat_plugin_init" ascii //weight: 3
        $x_3_2 = "RAT_SHARE_DIFFICULTY" ascii //weight: 3
        $x_3_3 = "\\AppData\\Roaming\\crashpad\\state.log" ascii //weight: 3
        $x_3_4 = "C:\\Windows\\System32\\fodhelper.exe" ascii //weight: 3
        $x_3_5 = "mine_start" ascii //weight: 3
        $x_3_6 = "mine_on_start" ascii //weight: 3
        $x_3_7 = "RAT_CONTROL" ascii //weight: 3
        $x_3_8 = "RAT_POOL" ascii //weight: 3
        $x_3_9 = "RAT_PSK" ascii //weight: 3
        $x_1_10 = "exfil_req" ascii //weight: 1
        $x_1_11 = "mine_start" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_3_*) and 1 of ($x_1_*))) or
            ((6 of ($x_3_*))) or
            (all of ($x*))
        )
}

