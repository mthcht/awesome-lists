rule HackTool_Win64_Barys_2147985316_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Barys!atmn"
        threat_id = "2147985316"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Barys"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "read_self_payload FAILED (no trailer?)" ascii //weight: 3
        $x_3_2 = "stage len=%lu first=%02X%02X%02X" ascii //weight: 3
        $x_3_3 = "ldr_load_mem FAILED: %s" ascii //weight: 3
        $x_3_4 = "mapped at %p OK" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

