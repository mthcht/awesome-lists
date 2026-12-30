rule Trojan_Win32_ArtexForkSqlcmdTask_A_2147985627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkSqlcmdTask.A"
        threat_id = "2147985627"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkSqlcmdTask"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "sqlcmd" wide //weight: 1
        $x_1_2 = "osql" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

