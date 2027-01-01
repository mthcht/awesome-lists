rule Trojan_Win64_Remcos_NR_2147901858_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.NR!MTB"
        threat_id = "2147901858"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Failed to execute the .bat file" ascii //weight: 1
        $x_1_2 = "cmd/Cstart/B" ascii //weight: 1
        $x_1_3 = "Failed to download the filesrc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_RP_2147919949_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.RP!MTB"
        threat_id = "2147919949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "205"
        strings_accuracy = "High"
    strings:
        $x_100_1 = "Kronus.exe" ascii //weight: 100
        $x_100_2 = "Kronus.dll" ascii //weight: 100
        $x_1_3 = "ctx---- [ hijack ]" ascii //weight: 1
        $x_1_4 = "[ KeepUnwinding ]" ascii //weight: 1
        $x_1_5 = "bcrypt.dll" ascii //weight: 1
        $x_1_6 = "PROCESSOR_COUNT" ascii //weight: 1
        $x_1_7 = "anonymous namespace'" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_AREM_2147930781_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.AREM!MTB"
        threat_id = "2147930781"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 ff c1 45 89 dd 31 d3 41 0f b6 d3 41 c1 ed 18 8b 94 ?? ?? ?? ?? ?? 42 33 14 a8 44 0f b6 eb 42 33 94 a8 ?? ?? ?? ?? 41 89 dd 41 c1 ed 18 42 33 94 a8 ?? ?? ?? ?? 41 89 d6 44 89 da 41 c1 eb 10 0f b6 d6 45 0f b6 db 41 89 d5 42 8b 94 a8 ?? ?? ?? ?? 44 31 f2 42 33 94 98 ?? ?? ?? ?? 41 89 d7 0f b6 d7 c1 eb 10 41 89 d3 0f b6}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_GVA_2147935571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.GVA!MTB"
        threat_id = "2147935571"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 01 d0 44 89 c2 31 ca 88 10 48 8b 55 10 48 8b 45 f8 48 01 d0 0f b6 00 0f b6 d0}  //weight: 3, accuracy: High
        $x_2_2 = {48 01 d0 44 89 c2 31 ca 88 10 48 83 45 f8 01 48 8b 45 f8 48 3b 45 18}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_GVB_2147935572_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.GVB!MTB"
        threat_id = "2147935572"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 01 d0 89 ca 88 10 48 8b 55 10 48 8b 45 f8 48 01 d0 44 0f b6 00}  //weight: 3, accuracy: High
        $x_2_2 = {0f b6 0c 02 48 8b 55 10 48 8b 45 f8 48 01 d0 44 89 c2 31 ca 88 10 48 83 45 f8 01 48 8b 45 f8 48 3b 45 18}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_NQA_2147956409_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.NQA!MTB"
        threat_id = "2147956409"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4f 33 4c d8 10 4c 89 09 4c 8b 0a 49 c1 c1 03 4c 33 09}  //weight: 1, accuracy: High
        $x_2_2 = "*!*%*)*-*1*5*9*=*A*E*I*M*Q*U*Y*]*a*e*i*m*q*u*y*" ascii //weight: 2
        $x_1_3 = "OpenRemoteBaseKey" ascii //weight: 1
        $x_1_4 = "DependencyInjection" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_GTD_2147958503_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.GTD!MTB"
        threat_id = "2147958503"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {44 8b 7c 24 ?? 4c 8b 6c 24 ?? 41 8d 47 ?? 89 44 24 ?? 45 3b 7d ?? 73 ?? 41 8b c7 41 0f b6 44 05 ?? 33 c7 44 0f b6 e0 41 3b 76 ?? 73 ?? 8b c6 45 88 64 06 ?? ff c6 3b ee}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_ARO_2147962394_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.ARO!MTB"
        threat_id = "2147962394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0f 57 c0 48 89 5d c0 41 b8 26 00 00 00 48 89 5d c8 48 8d 15 fb 7b 03 00 48 8d 4d b0 0f 11 45 b0 e8 ?? ?? ?? ?? 48 8d 15 0f 7c 03 00 48 8d 0d a0 ef 03 00 e8 ?? ?? ?? ?? 48 83 7d c8 0f 4c 8d 45 b0 48 8d 55 b0 4c 0f 47 45 b0}  //weight: 3, accuracy: Low
        $x_2_2 = {48 83 7d a0 07 4c 8d 45 88 48 8d 55 00 48 89 5c 24 20 4c 0f 47 45 88 48 83 7d 18 07 48 0f 47 55 00 45 33 c9 33 c9 ff 15 ?? ?? ?? ?? 48 8b 55 a0 8b f8 c1 ef 1f 40 80 f7 01 48 83 fa 07}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_ARO_2147962394_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.ARO!MTB"
        threat_id = "2147962394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {c6 85 74 0a 00 00 4d c6 85 75 0a 00 00 dc c6 85 76 0a 00 00 00 c6 85 77 0a 00 00 b0 c6 85 78 0a 00 00 15 c6 85 79 0a 00 00 ce c6 85 7a 0a 00 00 4e c6 85 7b 0a 00 00 0a c6 85 7c 0a 00 00 c9 c6 85 7d 0a 00 00 c6 c6 85 7e 0a 00 00 d4 c6 85 7f 0a 00 00 25 c6 85 80 0a 00 00 14 c6 85 81 0a 00 00 27 c6 85 82 0a 00 00 ab c6 85 83 0a 00 00 55 c6 85 84 0a 00 00 67 c6 85 85 0a 00 00 3c c6 85 86 0a 00 00 80 c6 85 87 0a 00 00 76 c6 85 88 0a 00 00 c1 c6 85 89 0a 00 00 6f c6 85 8a 0a 00 00 37 c6 85 8b 0a 00 00 e8 c6 85 8c 0a 00 00 bb}  //weight: 2, accuracy: High
        $x_1_2 = {c6 85 66 0a 00 00 4d c6 85 67 0a 00 00 01 c6 85 68 0a 00 00 d9 c6 85 69 0a 00 00 cc c6 85 6a 0a 00 00 ee c6 85 6b 0a 00 00 cc c6 85 6c 0a 00 00 96 c6 85 6d 0a 00 00 42 c6 85 6e 0a 00 00 a0 c6 85 6f 0a 00 00 23 c6 85 70 0a 00 00 68 c6 85 71 0a 00 00 ae c6 85 72 0a 00 00 b8 c6 85 73 0a 00 00 9d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_AKRE_2147965416_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.AKRE!MTB"
        threat_id = "2147965416"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8d 05 ed d7 07 00 b2 34 48 8d 4d d7 e8 ?? ?? ?? ?? 48 8d 0d 13 37 09 00 e8 ?? ?? ?? ?? 48 8d 0d 07 37 09 00 48 8b f0 e8 ?? ?? ?? ?? 4c 8d 45 97 48 8b f8 48 8d 15 d1 d7 07 00 48 8d 4d f7}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_ART_2147967312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.ART!MTB"
        threat_id = "2147967312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b8 06 00 00 00 48 8d 15 84 a0 03 00 48 8d 4c 24 40 e8 ?? ?? ?? ?? 0f 57 c0 0f 11 45 a8 4c 89 7d b8 4c 89 7d c0 0f 10 00 0f 11 45 a8 0f 10 48 10 0f 11 4d b8 4c 89 78 10 48 c7 40 18 0f}  //weight: 1, accuracy: Low
        $x_2_2 = {66 89 47 0c 48 8d 4f 0e 4d 8b c6 49 8b d4 e8 ?? ?? ?? ?? 42 c6 04 3f 00 41 b8 04 00 00 00 48 8d 15 e4 9b 03 00 48 8d 4d 87 e8 ?? ?? ?? ?? 0f 10 00 0f 11 45 07 0f 10 48 10 0f 11 4d 17 4c 89 68 10 48 c7 40 18 0f}  //weight: 2, accuracy: Low
        $x_3_3 = "132.243.225.43" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_VGZ_2147967348_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.VGZ!MTB"
        threat_id = "2147967348"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "\\Sources\\Add\\adistot\\x64\\Release\\adistot.pdb" ascii //weight: 1
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = {68 74 74 70 3a 2f 2f [0-64] 2e 65 78 65}  //weight: 1, accuracy: Low
        $x_1_4 = "powershell -NoProfile -ExecutionPolicy Bypass -Command" ascii //weight: 1
        $x_1_5 = "system_cache_log.txt" ascii //weight: 1
        $x_1_6 = "math_tasks_log.txt" ascii //weight: 1
        $x_1_7 = "Add-MpPreference -ExclusionPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_ARS_2147969303_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.ARS!MTB"
        threat_id = "2147969303"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 14 03 49 89 c0 41 83 e0 ?? 31 ca 43 32 14 01 41 89 c0 83 c1 ?? 41 c1 e8 ?? 44 31 c2 88 14 03 48 83 c0 ?? 48 3d ?? ?? ?? ?? 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_A_2147970552_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.A!AMTB"
        threat_id = "2147970552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\Sources\\Add\\certpert\\x64\\Release\\certpert.pdb" ascii //weight: 2
        $x_2_2 = "http://80.253.249.169:5000/sperm.exe" ascii //weight: 2
        $x_1_3 = "ALPC message sent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_B_2147970553_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.B!AMTB"
        threat_id = "2147970553"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\Sources\\Add\\macosos\\x64\\Release\\macosos.pdb" ascii //weight: 1
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\TempOptimizer_" ascii //weight: 1
        $x_1_3 = "http://83.217.209.169:5553/files/nooow.exe" ascii //weight: 1
        $x_1_4 = "\\upers.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_GVZ_2147972453_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.GVZ!MTB"
        threat_id = "2147972453"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "hpreaderfprefs.dat" wide //weight: 1
        $x_1_2 = "pdfwrite -c .setpdfwrite -f" wide //weight: 1
        $x_1_3 = "hpreaderrestrict.ini" wide //weight: 1
        $x_1_4 = "\\Haihaisoft\\XPDF\\Cache" wide //weight: 1
        $x_1_5 = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders" wide //weight: 1
        $x_1_6 = "\\Haihaisoft PDF Reader\\Temp" wide //weight: 1
        $x_1_7 = "\\Haihaisoft\\XPDF\\Indiv.key" wide //weight: 1
        $x_1_8 = "Enter password for test.pdf" wide //weight: 1
        $x_1_9 = "hpreader.exe" wide //weight: 1
        $x_1_10 = "Software\\WinRAR\\Paths" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_AHB_2147974643_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.AHB!MTB"
        threat_id = "2147974643"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f b6 3c ?? 8d 5f bf 89 fd 40 80 cd ?? 80 fb ?? 40 0f b6 dd 0f 43 df 0f b6 fb 44 31 ?? 44 69 ?? ?? ?? ?? ?? 48 ff c6 49 39 f1 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_AHA_2147976376_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.AHA!MTB"
        threat_id = "2147976376"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "STUFE 1: Generiere Tempor" ascii //weight: 30
        $x_20_2 = "Erstelle Ordner in AppData\\Local..." ascii //weight: 20
        $x_10_3 = "Stufe 4.5: Lade EXE-Datei herunter" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remcos_A_2147985733_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remcos.A!MTB"
        threat_id = "2147985733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remcos"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "remcos-exit" ascii //weight: 20
        $x_30_2 = {0f b6 54 24 6f 48 83 c0 ?? 32 50 ff 48 83 c1 ?? 88 51 ff 4c 39 c0 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

