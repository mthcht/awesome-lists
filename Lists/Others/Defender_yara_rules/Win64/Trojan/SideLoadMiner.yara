rule Trojan_Win64_SideLoadMiner_AL_2147985710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SideLoadMiner.AL!MTB"
        threat_id = "2147985710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SideLoadMiner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {8d 54 05 00 83 e2 1f 8a 94 14 8c 00 00 00 41 30 54 05 00 48 ff c0 44 39 c0}  //weight: 3, accuracy: High
        $x_2_2 = {8a 11 48 ff c1 31 f2 c1 ee 08 0f b6 d2 41 33 34 97 83 e8 01}  //weight: 2, accuracy: High
        $x_1_3 = "pSideLoadSvc" ascii //weight: 1
        $x_1_4 = "cmd.exe /c schtasks /Run /TN SideLoadBoot" ascii //weight: 1
        $x_1_5 = "cmd.exe /c schtasks /Delete /TN SideLoadBoot" ascii //weight: 1
        $x_1_6 = "cmd.exe /c schtasks /Run /TN SideLoadSvc" ascii //weight: 1
        $x_1_7 = "cmd.exe /c schtasks /Delete /TN SideLoadSvc" ascii //weight: 1
        $x_1_8 = "cmd.exe /c schtasks /Run /TN SideLoadWatch" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

