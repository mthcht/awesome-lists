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

