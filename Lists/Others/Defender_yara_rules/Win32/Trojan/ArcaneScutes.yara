rule Trojan_Win32_ArcaneScutes_ZZ_2147985187_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArcaneScutes.ZZ!sms"
        threat_id = "2147985187"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArcaneScutes"
        severity = "Critical"
        info = "sms: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {2f 2f 20 76 c7 44 24 ?? 61 72 20 6f c7 44 24 ?? 6c 64 4a 77 c7 44 24 ?? 74 56 61 6c c7 44 24 ?? 20 3d 20 27}  //weight: 10, accuracy: Low
        $x_10_2 = {ef cd ab 89 c7 45 ?? 67 45 23 01 83 fe 08 72 ?? 44 8d 56 f8 8b d3 45 85 d2 74 ?? 44 8b c3 4c 8d 4d ?? 41 8a 01 41 8d 0c 10 42 38 04 39 75 ?? 41 ff c0 49 ff c1 41 83 f8 08 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

