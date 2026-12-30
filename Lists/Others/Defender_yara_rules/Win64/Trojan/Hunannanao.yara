rule Trojan_Win64_Hunannanao_2147985594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Hunannanao!atmn"
        threat_id = "2147985594"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Hunannanao"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "GGProtectSvc" wide //weight: 3
        $x_3_2 = "\\\\.\\GGProtect64" wide //weight: 3
        $x_3_3 = "[detect] scanning installed AV ..." wide //weight: 3
        $x_1_4 = "KillPid" ascii //weight: 1
        $x_1_5 = "GGProtect64.sys" wide //weight: 1
        $x_1_6 = "SELECT * FROM AntiVirusProduct" wide //weight: 1
        $x_1_7 = "DynamicAvNames" ascii //weight: 1
        $x_1_8 = "AUTH_KEY" ascii //weight: 1
        $x_1_9 = "IOCTL_KILL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 6 of ($x_1_*))) or
            ((3 of ($x_3_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

