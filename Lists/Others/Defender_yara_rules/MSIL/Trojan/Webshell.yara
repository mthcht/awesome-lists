rule Trojan_MSIL_Webshell_AW_2147846437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AW!MTB"
        threat_id = "2147846437"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {13 05 11 05 02 6f 16 00 00 0a 6f 4c 00 00 0a 26 11 05 11 04 6f 4c 00 00 0a 26 11 05 09 6f 4c 00 00 0a 26 11 05 6f 4d 00 00 0a 26 11 04 6f 4e 00 00 0a 13 06 02 6f 16 00 00 0a 6f 4f 00 00 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_AW_2147846437_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AW!MTB"
        threat_id = "2147846437"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {72 9f 00 00 70 d0 24 00 00 01 28 ?? ?? ?? 0a 72 af 00 00 70 17 8d ?? ?? ?? 01 13 08 11 08 16 d0 01 00 00 1b 28 ?? ?? ?? 0a a2 11 08 28 ?? ?? ?? 0a 14 17 8d ?? ?? ?? 01 13 09 11 09 16 09 a2 11 09}  //weight: 2, accuracy: Low
        $x_1_2 = "__Render__control1" ascii //weight: 1
        $x_1_3 = "payload" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_AB_2147850013_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AB!MTB"
        threat_id = "2147850013"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {73 1c 00 00 0a 28 14 00 00 0a 07 6f 16 00 00 0a 28 14 00 00 0a 07 6f 16 00 00 0a 6f 2d 00 00 0a 11 06 16 11 06 8e 69 6f 1e 00 00 0a 28 2e 00 00 0a 6f 2c 00 00 0a 02 6f 0a 00 00 0a 6f 2a 00 00 0a 08 1f 10 6f 2f 00 00 0a 6f 2c 00 00 0a de 03 26}  //weight: 5, accuracy: High
        $x_5_2 = {28 10 00 00 0a 28 10 00 00 0a 28 10 00 00 0a 72 ?? ?? ?? ?? 28 11 00 00 0a 6f 12 00 00 0a 28 11 00 00 0a 6f 12 00 00 0a 28 11 00 00 0a 6f 12 00 00 0a 0a 72 ?? ?? ?? ?? 0b 73 13 00 00 0a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_AB_2147850013_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AB!MTB"
        threat_id = "2147850013"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0a 20 94 01 00 00 6f ?? 00 00 0a 00 dd cb 04 00 00 11 05 28 ?? 00 00 0a 28 ?? 00 00 0a 13 06 11 06 28 ?? 00 00 0a 00 28 ?? 00 00 0a 07 6f ?? 00 00 0a 16 91 13 07 16 13 08 2b 16 00 11 06 11 08 11 06 11 08 91 11 07 61 d2 9c 00 11 08 17 58 13 08 11 08 11 06 8e 69 fe 04 13 14 11 14 2d dc}  //weight: 6, accuracy: Low
        $x_2_2 = {41 70 70 5f 57 65 62 5f ?? ?? ?? ?? ?? ?? (61|2d|7a|30|2d|39) (61|2d|7a|30|2d|39) 2e 64 6c 6c}  //weight: 2, accuracy: Low
        $x_1_3 = "UrlEncode" ascii //weight: 1
        $x_1_4 = "Reverse" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_RPZ_2147888263_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.RPZ!MTB"
        threat_id = "2147888263"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "IIsWebVirtualDir" wide //weight: 1
        $x_1_2 = "IIS://localhost/W3SVC" wide //weight: 1
        $x_1_3 = "Process Kill Success" wide //weight: 1
        $x_1_4 = "r00ts Team WebShell" wide //weight: 1
        $x_1_5 = "Hello! Hack.  By Faker" wide //weight: 1
        $x_1_6 = "Bin_Button_KillMe" wide //weight: 1
        $x_1_7 = "Add xp_cmdshell" wide //weight: 1
        $x_1_8 = "tools/download.ashx" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_RPX_2147888806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.RPX!MTB"
        threat_id = "2147888806"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "3g/bottom.ascx" wide //weight: 1
        $x_1_2 = "3g/solutitop.aspx" wide //weight: 1
        $x_1_3 = "OGVlYjU4NDEzMjYzMQ==" wide //weight: 1
        $x_1_4 = "www.gov.cn" wide //weight: 1
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "Encoding" ascii //weight: 1
        $x_1_7 = "Convert" ascii //weight: 1
        $x_1_8 = "Concat" ascii //weight: 1
        $x_1_9 = "GetBytes" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_MBER_2147895850_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.MBER!MTB"
        threat_id = "2147895850"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "61"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 28 0c 00 00 0a 20 80 c3 c9 01 6f 0d 00 00 0a}  //weight: 10, accuracy: High
        $x_10_2 = "qifwqdrbsarz" ascii //weight: 10
        $x_10_3 = {41 70 70 5f 57 65 62 5f [0-22] 2e 64 6c 6c}  //weight: 10, accuracy: Low
        $x_10_4 = {02 6f 14 00 00 0a 72 37 00 00 70 72 3b 00 00 70 6f 15 00 00 0a 00 28 16 00 00 0a 02 6f}  //weight: 10, accuracy: High
        $x_10_5 = "FrameworkInitialize" ascii //weight: 10
        $x_10_6 = "CreateDecryptor" ascii //weight: 10
        $x_1_7 = {35 7e 00 2f 00 43 00 6f 00 6d 00 6d 00 6f 00 6e 00 2f 00 71 00 69 00 66 00 77 00 71 00 64 00 72 00 62 00 73 00 61 00 72 00 7a 00 2e 00 61 00 73 00 70 00 78 00 00 03 6b 00 00 21 38 00 65 00 64 00 62 00 32 00 33 00 31 00 36 00 30 00 64 00 31 00 35 00 37 00 31 00 61 00 30 00 00 03 55 00 00 35 7e 00 2f 00 43}  //weight: 1, accuracy: High
        $x_1_8 = {7e 00 2f 00 43 00 6f 00 6d 00 6d 00 6f 00 6e 00 2f 00 69 00 61 00 62 00 78 00 65 00 64 00 74 00 6c 00 74 00 74 00 65 00 78 00 2e 00 61 00 73 00 70 00 78 00 00 03 6b 00 00 21 38 00 65 00 64 00 62 00 32 00 33 00 31 00 36 00 30 00 64 00 31 00 35 00 37 00 31 00 61 00 30 00 00 03 55 00 00 35 7e 00 2f 00 43}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((6 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Webshell_AMAF_2147900795_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AMAF!MTB"
        threat_id = "2147900795"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0a 25 16 9a 74 ?? 00 00 01 fe ?? ?? ?? 25 17 9a 74 ?? 00 00 01 fe ?? ?? ?? 25 19 9a 17 28 ?? 00 00 0a 0b 26 28 ?? 00 00 0a 26 03}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_SPDO_2147908218_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.SPDO!MTB"
        threat_id = "2147908218"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {03 17 8d 50 00 00 01 0d 09 16 1f 2c 9d 09 6f ?? ?? ?? 0a 0a 16 0b 2b 25}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_VG_2147922486_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.VG!MTB"
        threat_id = "2147922486"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DownLoadPage.aspx" wide //weight: 1
        $x_1_2 = "ShowSQL.aspx" wide //weight: 1
        $x_1_3 = "ShowLog.aspx" wide //weight: 1
        $x_1_4 = "Index.aspx" wide //weight: 1
        $x_1_5 = "CallPage.aspx" wide //weight: 1
        $x_1_6 = "payloadStoreName" wide //weight: 1
        $x_1_7 = "d0079d9c035490ee" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_GV_2147922487_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.GV!MTB"
        threat_id = "2147922487"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "App_global.asax.pzw_bvxi" ascii //weight: 1
        $x_1_2 = "Create_ASP_async_aspx" ascii //weight: 1
        $x_4_3 = "3c6e0b8a9c15224a" wide //weight: 4
        $x_4_4 = "{payloadStoreName}" wide //weight: 4
        $x_1_5 = "SSO.aspx" wide //weight: 1
        $x_1_6 = "API.aspx" wide //weight: 1
        $x_1_7 = "async.aspx" wide //weight: 1
        $x_1_8 = "Login.aspx" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Webshell_GV_2147922487_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.GV!MTB"
        threat_id = "2147922487"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Dim r=HttpContext.Current.Response" ascii //weight: 1
        $x_1_2 = {44 00 69 00 6d 00 20 00 74 00 3d 00 [0-32] 49 00 4f 00 2e 00 50 00 61 00 74 00 68 00 2e 00 47 00 65 00 74 00 54 00 65 00 6d 00 70 00 50 00 61 00 74 00 68 00}  //weight: 1, accuracy: Low
        $x_1_3 = {44 69 6d 20 74 3d [0-32] 49 4f 2e 50 61 74 68 2e 47 65 74 54 65 6d 70 50 61 74 68}  //weight: 1, accuracy: Low
        $x_1_4 = "r.WriteFile(t & \"o\")" ascii //weight: 1
        $x_1_5 = "r.WriteFile(t & \"e\")" ascii //weight: 1
        $x_1_6 = {2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 2f 00 57 00 69 00 6e 00 53 00 78 00 53 00 2f 00 [0-32] 5f 00 6e 00 65 00 74 00 66 00 78 00 34 00 2d 00 61 00 73 00 70 00 6e 00 65 00 74 00 5f 00 77 00 65 00 62 00 61 00 64 00 6d 00 69 00 6e 00}  //weight: 1, accuracy: Low
        $x_1_7 = {2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 57 69 6e 64 6f 77 73 2f 57 69 6e 53 78 53 2f [0-32] 5f 6e 65 74 66 78 34 2d 61 73 70 6e 65 74 5f 77 65 62 61 64 6d 69 6e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (5 of ($x*))
}

rule Trojan_MSIL_Webshell_AMI_2147922623_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AMI!MTB"
        threat_id = "2147922623"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 0b 28 ?? 00 00 0a 06 6f ?? 00 00 0a 0c 73 ?? 00 00 0a 08 08 6f ?? 00 00 0a 07 16 02 6f 0e 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 0d 02 6f ?? 00 00 0a 6f ?? 00 00 0a 72 ?? 00 00 70 6f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_MBWA_2147926109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.MBWA!MTB"
        threat_id = "2147926109"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {6c 00 6f 00 61 00 64 00 39 00 36 00 51 00 4a 00 00 09 4c 00 6f 00 61 00 64 00 00 05 4c 00 59}  //weight: 2, accuracy: High
        $x_1_2 = "202cb962ac59075b" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_EAAU_2147929830_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.EAAU!MTB"
        threat_id = "2147929830"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 11 0b 11 0c 11 0d 6f 92 00 00 0a 6f 23 00 00 0a 72 19 16 00 70 28 24 00 00 0a 6f 93 00 00 0a 26 00 11 0d 17 58 13 0d 11 0d 11 0c 6f 94 00 00 0a fe 04 13 10 11 10 2d c7}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_MBS_2147934926_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.MBS!MTB"
        threat_id = "2147934926"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 a0 03 00 00 95 5f 7e 36 00 00 04 20 f2 01 00 00 95 61 58 81 07 00 00 01 11 28 18 95 7e 36 00 00 04 1f 67}  //weight: 1, accuracy: High
        $x_1_2 = {17 59 11 20 20 72 06 00 00 95 5f 11 20 20 9e 0d 00 00 95 61 58 80 1b 00 00 04}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_MSIL_Webshell_MBT_2147934981_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.MBT!MTB"
        threat_id = "2147934981"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {17 59 11 20 20 30 0e 00 00 95 5f 11 20 20 ef 05 00 00 95 61 59}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_AWB_2147944502_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AWB!MTB"
        threat_id = "2147944502"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0b 11 05 11 04 09 08 02 6f ?? 00 00 0a 28 ?? 00 00 0a 74 ?? 00 00 01 7b ?? 00 00 0a 25 16 03 a2 25 17 04 a2 25 18 06 a2 25 19 07 a2 26 07 00 02 6f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_AWB_2147944502_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.AWB!MTB"
        threat_id = "2147944502"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {13 04 00 02 11 04 6f ?? 00 00 0a 6f ?? 00 00 0a 28 ?? 00 00 06 16 fe 01 13 10 11 10 3a ?? ?? ?? ?? 00 09 17 58 0d 07 ?? ?? ?? 00 70 11 04 6f ?? 00 00 0a 6f}  //weight: 3, accuracy: Low
        $x_1_2 = "Directory delete new success" wide //weight: 1
        $x_1_3 = "Directory Renamed Success" wide //weight: 1
        $x_1_4 = "File Renamed Success" wide //weight: 1
        $x_1_5 = "File Copy Success" wide //weight: 1
        $x_1_6 = "Directory created success" wide //weight: 1
        $x_1_7 = "File Delete Success" wide //weight: 1
        $x_1_8 = "Process Kill Success" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_GVA_2147946063_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.GVA!MTB"
        threat_id = "2147946063"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "txtNewPasswordConfirmed" ascii //weight: 3
        $x_3_2 = "lnkForgotPassword" ascii //weight: 3
        $x_3_3 = "lnkForgotPassword_Click" ascii //weight: 3
        $x_3_4 = "chkAutoLogin" ascii //weight: 3
        $x_1_5 = "~/frmResetURL.aspx" wide //weight: 1
        $x_1_6 = "~/MasterPages/Dummy.Master" wide //weight: 1
        $x_1_7 = "~/frmForgotPassword.aspx" wide //weight: 1
        $x_1_8 = "@EmailAddress" wide //weight: 1
        $x_2_9 = "imgCaptcha" wide //weight: 2
        $x_2_10 = "CaptchaImage" wide //weight: 2
        $x_1_11 = "txtCaptcha" wide //weight: 1
        $x_1_12 = "~/CompileSite.aspx" wide //weight: 1
        $x_1_13 = "~/LoginPreview.aspx" wide //weight: 1
        $x_1_14 = "grenhy" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_SPZB_2147948742_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.SPZB!MTB"
        threat_id = "2147948742"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {13 06 07 13 09 1f 0b 8d 01 00 00 01 13 0a 11 0a 16 11 09 a2 11 0a 17 72 f6 04 00 70 a2 11 0a 18 11 06}  //weight: 2, accuracy: High
        $x_1_2 = "osvmhdfl.dll" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_EM_2147976565_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.EM!MTB"
        threat_id = "2147976565"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 06 08 06 08 91 20 fa 00 00 00 61 d2 9c 00 08 17 58 0c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_CFF_2147976855_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.CFF!MTB"
        threat_id = "2147976855"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {11 05 11 06 11 05 11 06 91 03 61 d2 9c 11 06 17 58 13 06 11 06 11 05 8e 69}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_DAA_2147984137_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAA!MTB"
        threat_id = "2147984137"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {c3 9e c5 93 2e 2d c3 a4 e2 80 98 c2 bd e2 80 b0 59 5d 6d 2e c5 92 c3 8d e2 80 9a 37 c3 9c e2 80 ba 15 76 c2 b7 c5 a0 2d c3 8c c3 8e c2 a2 2c 63 c2 b3 c3 bd 4c e2 80 93 69 79 c3 a5 2a c3 8c 19 c3 80 c3 bb 6c 7d c3 a9 c3 90 c3 8e c3 92 c3 8a c3 90 40 44 4a 60 60 62 2e c2 b2 45 e2 80 93 76 77 c3 9d 3d c5 92 c3 ae 42 5a 44 2b c2 ac 7d 70 0f c3 9f e2 80 94 c3 80 7d 5e 44 2c c2 b3 2a 6b 7b 43 02 c3 91 e2 84 a2 c3 9b c3 a4 1e e2 80}  //weight: 10, accuracy: High
        $x_10_2 = {c3 a3 c2 b1 e2 80 ba 49 c3 83 2b 03 05 7e c2 bd c2 a0 2e 68 c3 ae c3 ae c2 8d c3 8c 2d c3 ad 6a 2e 69 1b c3 b9 c3 b7 74 c2 8d c3 9e 17 c3 95 3d e2 80 b9 6f 63 c2 bd 2b 3b 6c 1c 75 6d c3 b0 c3 87 c3 b4 c3 8d 72 67 c3 ad cb 86 6c 0f c3 92 c6 92 35 c2 a0 7a 1c 06 1e c2 9d c3 93 3b c3 88 4e 4a 0a c5 a0 5c 19 1c 5c c3 95 1b e2 80 a2 e2 80 b9 25 72 e2 80 93 14 e2 80 98 4b c3 a0 17 c3 83 c3 a9 2c 2d 54 7c e2 80}  //weight: 10, accuracy: High
        $x_10_3 = {c2 9d 1b 48 4f cb 86 65 19 05 c3 84 2c 4d 0b c3 b7 e2 80 a2 e2 82 ac 2b 0b 56 c3 9e c3 89 e2 80 99 2c c2 af c3 8f 55 c2 b9 60 c5 bd 7b 2c c3 86 20 c3 96 25 c2 ac 01 70 4f 47 21 0b 7b 63 c3 ba c2 ba 00 24 c2 bb c2 ba 05 6f c2 b1 c2 ba 6d c3 ac 3b 29 65 c5 a1 c3 8e 2d c3 8d 61 62 c3 a2 c3 92 22 78 70 73}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_MSIL_Webshell_DAB_2147984138_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAB!MTB"
        threat_id = "2147984138"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 00 69 00 6d 00 20 00 ?? 00 3d 00 48 00 74 00 74 00 70 00 43 00 6f 00 6e 00 74 00 65 00 78 00 74 00 2e 00 43 00 75 00 72 00 72 00 65 00 6e 00 74 00 2e 00 52 00 65 00 73 00 70 00 6f 00 6e 00 73 00 65 00}  //weight: 1, accuracy: Low
        $x_1_2 = {44 00 69 00 6d 00 20 00 ?? 00 3d 00 48 00 74 00 74 00 70 00 43 00 6f 00 6e 00 74 00 65 00 78 00 74 00 2e 00 43 00 75 00 72 00 72 00 65 00 6e 00 74 00 2e 00 52 00 65 00 71 00 75 00 65 00 73 00 74}  //weight: 1, accuracy: Low
        $x_1_3 = {28 00 22 00 63 00 6d 00 64 00 22 00 2c 00 48 00 74 00 74 00 70 00 43 00 6f 00 6e 00 74 00 65 00 78 00 74 00 2e 00 43 00 75 00 72 00 72 00 65 00 6e 00 74 00 2e 00 52 00 65 00 71 00 75 00 65 00 73 00 74}  //weight: 1, accuracy: High
        $x_10_4 = "/.../.../.../.../.../.../.../.../Windows/WinSxS/" ascii //weight: 10
        $x_10_5 = {0a 6f 12 00 00 0a 0b 07 8c 01 00 00 1b 2d 12 28 01 00 00 2b 0b 02 7b 11 00 00 0a 07 6f 14 00 00 0a 07 0a 2b 00 06 2a 4a 02 28 15 00 00 0a 02 73 16 00 00 0a 7d 11 00 00 0a 2a 00 13 30 03 00 4f 00 00 00 07 00 00 11 02 28 18 00 00 0a 02 72 01 00 00 70 6f 19 00 00 0a 7e 05 00 00 04 2d 36 02 6f 1a 00 00 0a 28 1b 00 00 0a 80 06 00 00 04 17 8d 18 00 00 01 0a 06 16 72 01 00 00 70 a2 02 06 6f 1c 00 00 0a 28 1b 00 00 0a 80 07 00 00 04 17 80 05 00 00 04 2a 00 13 30 01 00 15 00 00 00 08 00 00 11 02 6f 1d 00 00 0a 6f 1e 00 00 0a 74 0a 00 00 01 0a 2b 00 06 2a 00 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Webshell_DAF_2147984405_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAF!MTB"
        threat_id = "2147984405"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {20 01 1c 1d 0e 04 07 01 1d 0e 04 20 00 12 2d 04 20 00 12 65 04 07 01 12 29 03 07 01 02 04 20 00 12 31 04 07 01 12 1c 03 00 00 0e 04 07 01 12 2d 07 20 03 12 71 08 08 02 04 07 01 12 6d 05 20 02 01 1c 08 03 07 01 08 03 07 01 1c}  //weight: 10, accuracy: High
        $x_5_2 = {01 13 00 69 00 e5 01 b5 00 79 00 e5 01 c4 00 81 00 e5 01 13 00 14 00 e5 01 13 00 1c 00 e5 01 13 00 24 00 e5 01 13 00 14 00 19 03 68 00 1c 00 19 03 68 00 59 00 b4 06 07 01 59 00 8d 02 0c 01 59 00 a6 02 18 01 24 00 19 03 68 00 89 00 e5 01 13 00 91 00 e5 01 13 00 99 00 e5 01 29 01 2c 00 62 03 6d 00 34 00 49 07 68 00 a1 00 5d 07 93 01 34 00 6c 07 9e 01 11 00 e5 01 13 00 34 00 e5 01 13 00 a9 00 e5 01 ad 01 41 00 e5 01 13 00 b1 00}  //weight: 5, accuracy: High
        $x_5_3 = {b9 07 29 01 b1 00 d4 07 b8 01 b9 00 16 08 bc 01 41 00 2c 08 c1 01 41 00 47 08 cc 01 59 00 0d 04 d1 01 59 00 2f 04 df 01 21 00 5f 08 e9 01 d1 00 77 08 ee 01 41 00 94 08 13 00 b1 00 b5 08 f9 01 d9 00 d7 08 94 00 41 00 63 04 13 00 b1 00 ea 08 06 02 41 00 03 09 94 00 41 00 8d 02 0c 01 21 00 1e 09 13 00 41 00 93 04 9d 00 e9 00 e5 01 13 00 61 00 e5 01 13 00 f1 00 e5 01 14 02 f9 00 e5 01 13 00 01 01 e5 01 29 01 09 01 e5 01 19 02 20 00 23 00 e3}  //weight: 5, accuracy: High
        $x_10_4 = {01 b2 01 06 00 ec 01 e5 01 0a 00 4a 02 20 02 0e 00 7b 02 70 02 0e 00 93 02 70 02 0a 00 cb 02 ad 02 0a 00 4d 03 23 03 0e 00 80 03 72 03 0e 00 9d 03 85 03 0e 00 f8 03 e5 03 0e 00 81 04 70 02 0e 00 d2 04 70 02 12 00 20 06 0a 06 12 00 39 06 0a 06 12 00 66 06 4e 06 06 00 90 06 7d 06 0a 00 db 06 b4 06 0a 00 f3 06 13 00 12 00 28 07 0b 07 06 00 47 07 e5 01 06 00 89 07 6a 07 0e 00 9d 07 72 03 06 00 fb 07 db 07 06 00 19 08 e5 01 0e 00 47 08 e5 03 12 00 72 08 53 08 0e 00 9f 08 72 03 0e 00 c1 08 72 03 06 00 47 09 7d 06 06 00 64 09 db 07 06 00 84 09 db 07 06 00 bc 09 a2 09 06 00 e5 09 d5 09 06 00 fc 09 d5 09}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_5_*))) or
            ((1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Webshell_DAD_2147984508_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAD!MTB"
        threat_id = "2147984508"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {08 b7 7a 5c 56 19 34 e0 89 08 b0 3f 5f 7f 11 d5 0a 3a 03 20 00 01 03 00 00 01 04 00 00 12 08 07 06 15 12 10 01 12 08 04 00 00 12 0d 07 06 15 12 10 01 12 0d 04 00 00 12 11 04 00 00 12 15 04 00 00 12 19 07 06 15 12 10 01 12 19 04 08 00 12 08 04 08 00 12 0d 04 08 00 12 11 04 08 00 12 15 04 08 00 12 19 02 13 00 04 20 00 13 00 07 06 15 12 1d 01 13 00 04 28 00 13 00 02 06 02 02 06 1c 04 20 00 12 29 03 20 00 02 04 20 00 12 2d 05 20 01 01 12 14 04 20 01 01 1c 03 20 00 08 05 20 01 01 12 31 04 28 00 12 29 03 28 00 02 04 28 00 12}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_DAG_2147984529_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAG!MTB"
        threat_id = "2147984529"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "106"
        strings_accuracy = "Low"
    strings:
        $x_100_1 = {65 6e 64 5f 63 6c 61 73 73 5f 73 75 62 5f [0-4] 5f 5f 5f 63 74 72 6c 5f 5f 5f 63 6f 6e 73 74 5f [0-32] 65 6e 64 69 66}  //weight: 100, accuracy: Low
        $x_100_2 = {65 6e 64 5f 73 75 62 5f 73 75 62 5f [0-4] 5f 5f 5f 63 74 72 6c 5f 5f 5f 63 6f 6e 73 74 5f [0-32] 65 6e 64 69 66}  //weight: 100, accuracy: Low
        $x_5_3 = "end_class_shared_sub_new" ascii //weight: 5
        $x_5_4 = "end_sub_shared_sub_new" ascii //weight: 5
        $x_5_5 = "end_sub_class_asp_class_global_asax" ascii //weight: 5
        $x_1_6 = {28 20 23 00 49 00 66 00 20 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_100_*) and 1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((1 of ($x_100_*) and 2 of ($x_5_*))) or
            ((2 of ($x_100_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Webshell_DAH_2147984543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAH!MTB"
        threat_id = "2147984543"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "end_sub_shared_sub_new" ascii //weight: 1
        $x_1_2 = "_windows_winsxs_x86_netfx4_aspnet_webadmin_b03f5f7f11d50a3a_4" ascii //weight: 1
        $x_1_3 = {28 20 23 00 49 00 66 00 20 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Webshell_DAI_2147984974_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Webshell.DAI!MTB"
        threat_id = "2147984974"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Webshell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "66"
        strings_accuracy = "Low"
    strings:
        $x_50_1 = {65 6e 64 5f 73 75 62 5f 73 75 62 5f [0-4] 5f 5f 5f 63 74 72 6c 5f 5f 5f 63 6f 6e 73 74 5f [0-32] 65 6e 64}  //weight: 50, accuracy: Low
        $x_50_2 = {65 6e 64 5f 63 6c 61 73 73 5f 73 75 62 5f [0-4] 5f 5f 5f 63 74 72 6c 5f 5f 5f 63 6f 6e 73 74 5f [0-32] 65 6e 64}  //weight: 50, accuracy: Low
        $x_10_3 = "FastObjectFactory_app_web_" ascii //weight: 10
        $x_5_4 = "end_class_shared_sub_new" ascii //weight: 5
        $x_5_5 = "end_sub_shared_sub_new" ascii //weight: 5
        $x_1_6 = "_windows_winsxs_x86_" ascii //weight: 1
        $x_1_7 = "_windows_winsxs_amd64_" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_50_*) and 1 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((1 of ($x_50_*) and 1 of ($x_10_*) and 2 of ($x_5_*))) or
            ((2 of ($x_50_*))) or
            (all of ($x*))
        )
}

