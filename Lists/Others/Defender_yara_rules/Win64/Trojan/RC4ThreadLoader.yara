rule Trojan_Win64_RC4ThreadLoader_A_2147984239_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RC4ThreadLoader.A"
        threat_id = "2147984239"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RC4ThreadLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 0f b6 c0 46 0f b6 04 06 44 0f b6 0a 44 01 c1 83 c0 01 44 01 c9 3c 20 44 0f b6 c1 41 0f 44 c3 48 83 c2 01 46 0f b6 54 04 ?? 44 88 52 ff 4c 8d 94 24 ?? ?? ?? ?? 46 88 4c 04 ?? 49 39 d2 75 ?? ba 01 00 00 00 45 31 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {0f b6 ca 0f b6 44 0c ?? 41 01 c0 45 0f b6 c8 46 0f b6 54 0c ?? 44 88 54 0c ?? 42 88 44 0c ?? 02 44 0c ?? 0f b6 c0 0f b6 44 04 ?? 30 44 13 ff 48 83 c2 01 48 81 fa ?? ?? ?? ?? 75 ?? 45 31 c9 31 d2 31 c9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

