rule Trojan_Win32_UnpackTransform_A_2147985442_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/UnpackTransform.A"
        threat_id = "2147985442"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "UnpackTransform"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_100_1 = {b4 75 c0 ec 04 f6 d4 fe c4 c0 e4 04 66 53 b7 32 30 fc 66 5b 80 f4 a2 88 23}  //weight: 100, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

