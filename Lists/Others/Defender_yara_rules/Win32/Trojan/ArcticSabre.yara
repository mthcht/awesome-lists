rule Trojan_Win32_ArcticSabre_ZZ_2147984097_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArcticSabre.ZZ!sms"
        threat_id = "2147984097"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArcticSabre"
        severity = "Critical"
        info = "sms: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f be 10 83 c2 bf 89 54 24 28 48 8d 44 24 70 84 c9 49 0f 45 c5 48 0f be 48 01 44 8d 41 9f 44 89 44 24 2c 83 fa 05 0f 87}  //weight: 10, accuracy: High
        $x_10_2 = "ER4y%#)dOV3a18El" ascii //weight: 10
        $x_10_3 = "secret-key=" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

