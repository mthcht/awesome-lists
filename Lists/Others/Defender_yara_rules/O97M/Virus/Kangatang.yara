rule Virus_O97M_Kangatang_A_2147933087_0
{
    meta:
        author = "defender2yara"
        detection_name = "Virus:O97M/Kangatang.gen!A"
        threat_id = "2147933087"
        type = "Virus"
        platform = "O97M: Office 97, 2000, XP, 2003, 2007, and 2010 macros - those that affect Word, Excel, and PowerPoint"
        family = "Kangatang"
        severity = "Critical"
        info = "gen: malware that is detected using a generic signature"
        signature_type = "SIGNATURE_TYPE_MACROHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = " Application.ScreenUpdating = False" ascii //weight: 1
        $x_1_2 = "ThisWorkbook.SaveCopyAs Filename:=Application.StartupPath & \"\\mypersonnel.xls\"" ascii //weight: 1
        $x_1_3 = "If ActiveWorkbook.Sheets(1).Name <> \"Kangatang\" Then" ascii //weight: 1
        $x_1_4 = "ThisWorkbook.Sheets(\"Kangatang\").Copy before:=ActiveWorkbook.Sheets(1)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Virus_O97M_Kangatang_A_2147933087_1
{
    meta:
        author = "defender2yara"
        detection_name = "Virus:O97M/Kangatang.gen!A"
        threat_id = "2147933087"
        type = "Virus"
        platform = "O97M: Office 97, 2000, XP, 2003, 2007, and 2010 macros - those that affect Word, Excel, and PowerPoint"
        family = "Kangatang"
        severity = "Critical"
        info = "gen: malware that is detected using a generic signature"
        signature_type = "SIGNATURE_TYPE_MACROHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {61 70 70 6c 69 63 61 74 69 6f 6e 2e 6f 6e 73 68 65 65 74 61 63 74 69 76 61 74 65 3d 22 6d 79 70 65 72 73 6f 6e 6e 65 6c [0-4] 2e 78 6c 73 21 61 6c 6c 6f 63 61 74 65 64 22}  //weight: 1, accuracy: Low
        $x_1_2 = "ifactiveworkbook.sheets(1).name<>\"kangatang\"thenapplication.screenupdating" ascii //weight: 1
        $x_1_3 = "thisworkbook.sheets(\"kangatang\").copybefore:=activeworkbook.sheets(1)activeworkbook.sheets(currentsh).selectapplication.screenupdating=trueendifendsub" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Virus_O97M_Kangatang_A_2147933087_2
{
    meta:
        author = "defender2yara"
        detection_name = "Virus:O97M/Kangatang.gen!A"
        threat_id = "2147933087"
        type = "Virus"
        platform = "O97M: Office 97, 2000, XP, 2003, 2007, and 2010 macros - those that affect Word, Excel, and PowerPoint"
        family = "Kangatang"
        severity = "Critical"
        info = "gen: malware that is detected using a generic signature"
        signature_type = "SIGNATURE_TYPE_MACROHSTR_EXT"
        threshold = "32"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {54 00 68 00 69 00 73 00 57 00 6f 00 72 00 6b 00 62 00 6f 00 6f 00 6b 00 2e 00 53 00 61 00 76 00 65 00 43 00 6f 00 70 00 79 00 41 00 73 00 20 00 46 00 69 00 6c 00 65 00 6e 00 61 00 6d 00 65 00 3a 00 3d 00 41 00 70 00 70 00 6c 00 69 00 63 00 61 00 74 00 69 00 6f 00 6e 00 2e 00 53 00 74 00 61 00 72 00 74 00 75 00 70 00 50 00 61 00 74 00 68 00 20 00 26 00 20 00 22 00 5c 00 6d 00 79 00 70 00 65 00 72 00 73 00 6f 00 6e 00 6e 00 65 00 6c 00 ?? 2e 00 78 00 6c 00 73 00 22 00}  //weight: 10, accuracy: Low
        $x_10_2 = {54 68 69 73 57 6f 72 6b 62 6f 6f 6b 2e 53 61 76 65 43 6f 70 79 41 73 20 46 69 6c 65 6e 61 6d 65 3a 3d 41 70 70 6c 69 63 61 74 69 6f 6e 2e 53 74 61 72 74 75 70 50 61 74 68 20 26 20 22 5c 6d 79 70 65 72 73 6f 6e 6e 65 6c ?? 2e 78 6c 73 22}  //weight: 10, accuracy: Low
        $x_10_3 = {41 00 70 00 70 00 6c 00 69 00 63 00 61 00 74 00 69 00 6f 00 6e 00 2e 00 4f 00 6e 00 53 00 68 00 65 00 65 00 74 00 41 00 63 00 74 00 69 00 76 00 61 00 74 00 65 00 20 00 3d 00 20 00 22 00 6d 00 79 00 70 00 65 00 72 00 73 00 6f 00 6e 00 6e 00 65 00 6c 00 ?? 2e 00 78 00 6c 00 73 00 21 00 61 00 6c 00 6c 00 6f 00 63 00 61 00 74 00 65 00 64 00 22 00}  //weight: 10, accuracy: Low
        $x_10_4 = {41 70 70 6c 69 63 61 74 69 6f 6e 2e 4f 6e 53 68 65 65 74 41 63 74 69 76 61 74 65 20 3d 20 22 6d 79 70 65 72 73 6f 6e 6e 65 6c ?? 2e 78 6c 73 21 61 6c 6c 6f 63 61 74 65 64 22}  //weight: 10, accuracy: Low
        $x_10_5 = "If ActiveWorkbook.Sheets(1).Name <> \"Kangatang\" Then" ascii //weight: 10
        $x_1_6 = "Application.ScreenUpdating = False" ascii //weight: 1
        $x_1_7 = "ThisWorkbook.Sheets(\"Kangatang\").Copy Before:=ActiveWorkbook.Sheets(1)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_10_*) and 2 of ($x_1_*))) or
            ((4 of ($x_10_*))) or
            (all of ($x*))
        )
}

