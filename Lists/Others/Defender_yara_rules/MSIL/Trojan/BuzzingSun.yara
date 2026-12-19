rule Trojan_MSIL_BuzzingSun_A_2147984779_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/BuzzingSun.A"
        threat_id = "2147984779"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "BuzzingSun"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {43 00 3a 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 44 00 61 00 74 00 61 00 5c 00 67 00 6d 00 6f 00 2e 00 74 00 78 00 74 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = "Tools\\Binn\\SQLCMD.EXE" wide //weight: 1
        $x_1_3 = "C:\\ProgramData\\gmpw.txt" wide //weight: 1
        $x_1_4 = "FindSqlCmd" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

