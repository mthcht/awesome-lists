rule Trojan_Win64_DllLoader_IQ_2147983874_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllLoader.IQ!MTB"
        threat_id = "2147983874"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {66 0f 6f ca f3 0f 6f 40 c0 0f 57 c8 0f 55 cb f3 0f 7f 48 c0 66 0f 6f ca f3 0f 6f 40 d0 0f 57 c2 0f 55 c3 f3 0f 7f 40 d0 f3 0f 6f 40 e0 0f 57 c8 0f 55 cb f3 0f 7f 48 e0 3b d1 72 a9}  //weight: 5, accuracy: High
        $x_4_2 = {0f b6 01 48 8d 49 01 34 4b f6 d0 88 41 ff 48 83 ea 01 75 ec}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

