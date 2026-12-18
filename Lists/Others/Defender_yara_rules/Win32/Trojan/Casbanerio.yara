rule Trojan_Win32_Casbanerio_GX_2147984767_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Casbanerio.GX!MTB"
        threat_id = "2147984767"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Casbanerio"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {55 8b ec 51 53 56 57 8b fa 89 45 fc 8b 45 fc 8b 10 ff 52 18 33 c0 55 68 ?? ?? ?? ?? 64 ff 30 64 89 20 6a 02 e8}  //weight: 1, accuracy: Low
        $x_5_2 = {03 1b 43 0a 43 1a 36 5d 00 36 60 32 5a 81 ac 10 36 b1 54 31 a1 b2 80 6c 80}  //weight: 5, accuracy: High
        $x_5_3 = {2c 80 5a 94 53 6e 9c b4 55 34 cd dd e6 19 69 ca}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

