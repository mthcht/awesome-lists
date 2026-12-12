rule Trojan_Win64_HighNoon_AH_2147983943_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/HighNoon.AH!MTB"
        threat_id = "2147983943"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "HighNoon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8b 0d 06 4b 02 00 83 0d 2f 4b 02 00 05 48 8d 15 20 4b 02 00 c7 05 1a 4b 02 00 04 00 00 00 ff 15 ?? ?? ?? ?? 45 33 c9 45 33 c0 41 8d 51 01 33 c9}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8b 0d c7 4a 02 00 48 8d 15 b0 70 00 00 e8 ?? ?? ?? ?? 48 8d 15 9c 70 00 00 48 89 03 48 8b 0d aa 4a 02 00 e8 ?? ?? ?? ?? 48 8d 15 76 70 00 00 48 89 43 08 48 8b 0d 93 4a 02 00 e8 ?? ?? ?? ?? 48 8d 15 9f 4a 02 00 41 b8 04 01 00 00 48 89 43 10}  //weight: 2, accuracy: Low
        $x_1_3 = "work_start" ascii //weight: 1
        $x_1_4 = "Workmain" ascii //weight: 1
        $x_1_5 = "netsvcs" ascii //weight: 1
        $x_1_6 = "net start" ascii //weight: 1
        $x_1_7 = "System32\\svchost.exe -k netsvcs" ascii //weight: 1
        $x_1_8 = "net stop" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_HighNoon_AO_2147984076_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/HighNoon.AO!MTB"
        threat_id = "2147984076"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "HighNoon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AemaNeliFpmeTteG" ascii //weight: 1
        $x_1_2 = "rundll32.exe \"%s\", sqlite3_get_version" ascii //weight: 1
        $x_1_3 = "About RbDoor" ascii //weight: 1
        $x_1_4 = "RbDoor, Version 1.0" ascii //weight: 1
        $x_1_5 = "RBDOOR" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

