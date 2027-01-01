rule Backdoor_Win32_Malgent_2147985349_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/Malgent!atmn"
        threat_id = "2147985349"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/rat/poll" wide //weight: 3
        $x_3_2 = "/rat/result" wide //weight: 3
        $x_3_3 = "/rat/upload" wide //weight: 3
        $x_3_4 = "BefundViewer" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Backdoor_Win32_Malgent_2147985349_1
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/Malgent!atmn"
        threat_id = "2147985349"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "task signature mismatch (not signed with this build's key)" wide //weight: 3
        $x_3_2 = "harvest_passwords" wide //weight: 3
        $x_3_3 = "keylog_start" wide //weight: 3
        $x_3_4 = "keylog_get" wide //weight: 3
        $x_1_5 = "/api/agent/register" wide //weight: 1
        $x_1_6 = "harvest_cookies" wide //weight: 1
        $x_1_7 = "SELECT origin_url, username_value, CAST(password_value AS BLOB) FROM logins" wide //weight: 1
        $x_1_8 = "DisableRealtimeMonitoring" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Backdoor_Win32_Malgent_2147985349_2
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/Malgent!atmn"
        threat_id = "2147985349"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Befunde_Praxisviewer.pdf.exe" ascii //weight: 3
        $x_3_2 = "/rat/poll?h=" wide //weight: 3
        $x_3_3 = "/rat/result" wide //weight: 3
        $x_1_4 = "UploadData" ascii //weight: 1
        $x_1_5 = "UploadString" ascii //weight: 1
        $x_1_6 = "ShowPdf" ascii //weight: 1
        $x_1_7 = "lastBc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

