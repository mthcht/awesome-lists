rule Trojan_Win64_RemcosRat_BC_2147984142_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemcosRat.BC!MTB"
        threat_id = "2147984142"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemcosRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "GetFileVersionInfoA" ascii //weight: 2
        $x_2_2 = "GetFileVersionInfoExW" ascii //weight: 2
        $x_2_3 = "GetFileVersionInfoSizeA" ascii //weight: 2
        $x_2_4 = "GetFileVersionInfoSizeW" ascii //weight: 2
        $x_2_5 = "GetFileVersionInfoW" ascii //weight: 2
        $x_10_6 = "StartNHCSiF" ascii //weight: 10
        $x_2_7 = "VerQueryValueA" ascii //weight: 2
        $x_2_8 = "VerQueryValueW" ascii //weight: 2
        $x_2_9 = "runas" ascii //weight: 2
        $x_2_10 = "Sleep" ascii //weight: 2
        $x_2_11 = "VirtualProtect" ascii //weight: 2
        $x_2_12 = "WriteFile" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

