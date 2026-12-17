rule Trojan_Win32_Horabot_AH_2147984614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Horabot.AH!MTB"
        threat_id = "2147984614"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Horabot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 fc 8b 55 f0 0f b6 5c 50 fe 0f b7 c6 c1 e8 08 32 d8 0f b6 c3 66 03 f0 66 0f af 75 ec 66 03 75 ea 8d 4d e4 0f b6 c3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

