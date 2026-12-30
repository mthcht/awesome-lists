rule Trojan_Win32_Slcdby_2147985583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Slcdby!atmn"
        threat_id = "2147985583"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Slcdby"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "passdata|'|'|" wide //weight: 3
        $x_3_2 = "proc|'|'|ER|'|'|Started " wide //weight: 3
        $x_2_3 = "KeylogPump" ascii //weight: 2
        $x_2_4 = "FmReceiveUpload" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

