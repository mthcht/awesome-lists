rule Trojan_Win32_CrestedPawn_ZZ_2147983086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CrestedPawn.ZZ!sms"
        threat_id = "2147983086"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CrestedPawn"
        severity = "Critical"
        info = "sms: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {33 c0 4c 8d 05 ?? ?? ?? ?? 41 b9 57 34 00 00 48 89 44 24 28 33 d2 33 c9 89 44 24 20 ff 15}  //weight: 10, accuracy: Low
        $x_10_2 = {ff c8 83 f8 1a 0f 87 ?? ?? ?? ?? 41 8b 8c 84 ?? ?? ?? ?? 49 03 cc ff e1}  //weight: 10, accuracy: Low
        $x_10_3 = {00 4f 50 45 4e 53 53 4c 5f 4e 4f 4e 50 49 43 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

