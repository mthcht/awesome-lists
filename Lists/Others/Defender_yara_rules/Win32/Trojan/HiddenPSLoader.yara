rule Trojan_Win32_HiddenPSLoader_MG_2147983686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/HiddenPSLoader.MG!MTB"
        threat_id = "2147983686"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "HiddenPSLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "-ExecutionPolicy Bypass -WindowStyle Hidden" wide //weight: 5
        $x_4_2 = "curl.exe -L --fail --retry 2" wide //weight: 4
        $x_4_3 = "-o \"%PSFILE%" wide //weight: 4
        $x_4_4 = "PSFILE=%TEMP%" wide //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

