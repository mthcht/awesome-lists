rule Trojan_Win64_QuasarRAT_A_2147842674_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.A!MTB"
        threat_id = "2147842674"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 89 d9 48 89 c3 31 c0 e8 ?? ?? fa ff 48 89 44 24 68 48 89 4c 24 38 48 89 c7 48 89 de 49 89 c8 e8 ?? ?? fe ff 48 8b 54 24 38 48 39 d0 0f}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_D_2147851341_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.D!MTB"
        threat_id = "2147851341"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "main.CrysisExperimental" ascii //weight: 2
        $x_2_2 = "main.DCRYSIS" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_E_2147901134_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.E!MTB"
        threat_id = "2147901134"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4d 89 63 18 48 8d 15 64 22 00 00 45 33 e4 4d 89 73 d8 48 8b f1 4c 89 65 0f 45 33 c9 4c 89 65 17 45 33 c0 44 89 65 1f 48 8d 4d 0f 44 89 65 23 44 89 65 0b 45 8b f4 45 8b fc 44 89 65 07 bf 01 00 00 00 ff 15}  //weight: 2, accuracy: High
        $x_2_2 = {48 8b 46 20 48 8d 55 17 44 8b 4d 0b 4d 8b c6 48 8b 4d 0f 44 89 64 24 30 c7 44 24 28 20 00 00 00 48 89 44 24 20 ff 15}  //weight: 2, accuracy: High
        $x_2_3 = {44 8b 46 18 48 8d 45 07 48 8b 56 10 45 33 c9 48 8b 4d 17 89 7c 24 48 48 89 44 24 40 48 8b 46 28 44 89 64 24 38 4c 89 64 24 30 c7 44 24 28 10 00 00 00 48 89 44 24 20 ff 15}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_DA_2147907653_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.DA!MTB"
        threat_id = "2147907653"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "**PIZZA TOWER ** New Client," ascii //weight: 20
        $x_1_2 = {2f 2f 63 64 6e 2e 64 69 73 63 6f 72 64 61 70 70 2e 63 6f 6d 2f 61 74 74 61 63 68 6d 65 6e 74 73 2f [0-100] 2f [0-15] 2e 62 61 74 [0-100] 26 43 4f 4d 50 55 54 45 52 4e 41 4d 45}  //weight: 1, accuracy: Low
        $x_1_3 = "//discord.com/api/webhooks/" ascii //weight: 1
        $x_1_4 = "getsockname" ascii //weight: 1
        $x_1_5 = "getpeername" ascii //weight: 1
        $x_1_6 = "getsockopt" ascii //weight: 1
        $x_1_7 = "setsockopt" ascii //weight: 1
        $x_1_8 = "closesocket" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_PAEY_2147914395_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.PAEY!MTB"
        threat_id = "2147914395"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AntiReverseTest\\AntiReverse" ascii //weight: 1
        $x_1_2 = "start /b PowerShell.exe /c $process = Start-Process -FilePath" ascii //weight: 1
        $x_1_3 = "-WindowStyle Hidden -PassThru" ascii //weight: 1
        $x_1_4 = "SOFTWARE\\Wow6432Node\\Microsoft\\VisualStudio\\14.0\\Setup\\VC" wide //weight: 1
        $x_1_5 = "tempting to start ssvchost.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_GZF_2147945773_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.GZF!MTB"
        threat_id = "2147945773"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 03 f5 45 8b 66 ?? 45 8b 6e ?? 4c 03 e5 41 8b 46 ?? 4c 03 ed 48 03 c5 48 89 44 24 ?? 41 39 7e ?? ?? ?? 66 66 0f 1f 84 00 00 00 00 00 41 8b 0c bc 48 8d 15 ?? ?? ?? ?? 48 03 cd 41 b8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? ff c7 41 3b 7e 18}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_GVA_2147951901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.GVA!MTB"
        threat_id = "2147951901"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 f8 8b 7c 24 34 0f b6 14 17 31 d0 89 fa 8b 7c 24 3c 88 04 37 46 89 f8 39 ee 7d 1a 0f b6 3c 33 85 c9 0f 84 38 01 00 00 89 f0 99 f7 f9 39 d1 77 cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_AAD_2147955161_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.AAD!MTB"
        threat_id = "2147955161"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell -NoProfile -WindowStyle Hidden" ascii //weight: 1
        $x_1_2 = "103.131.200.208" ascii //weight: 1
        $x_1_3 = "update/WindowsSystem.exe" ascii //weight: 1
        $x_1_4 = "PowerShell\\pshostsvc.exe" ascii //weight: 1
        $x_1_5 = "PSHostSvc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_PAHK_2147962770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.PAHK!MTB"
        threat_id = "2147962770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {55 48 89 e5 48 83 ec 20 e8 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 af 15 00 00 b8 00 00 00 00 48 83 c4 20 5d c3}  //weight: 2, accuracy: Low
        $x_2_2 = "owershell -w h -enc UwBUAEEAUgBUACAAUABPAFcARQBSAFMASABFAEwATAAgAC0AVwBpAG4AZABvAHcAUwB0" ascii //weight: 2
        $x_1_3 = "AHkAbABlACAASABpAGQAZABlAG4AIAAtAEEAIAAnAEEAZABkAC0ATQBwAFAAcgBlAGYAZQByAGU" ascii //weight: 1
        $x_1_4 = "AbgBjAGUAIAAtAEUAeABjAGwAdQBzAGkAbwBuAFAAYQB0AGgA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_AK_2147963903_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.AK!AMTB"
        threat_id = "2147963903"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b d1 44 69 c1 ?? ?? ?? ?? 41 81 f0 ?? ?? ?? ?? 44 89 44 96 ?? ff c1 83 f9 ?? 7c e4}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_ABQR_2147965866_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.ABQR!MTB"
        threat_id = "2147965866"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 8b d0 41 8d 40 ?? 0f b6 0c 3a 41 2a c8 41 ff c0 80 e9 ?? 32 c8 c0 c9 ?? 88 0c 3a 41 81 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_PAA_2147970029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.PAA!MTB"
        threat_id = "2147970029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 0f b6 01 89 d0 83 e0 1f 44 89 c7 41 02 3c 03 89 f8 44 01 c8 44 0f b6 c8 0f b6 c0 44 0f b6 54 04 60 44 88 11 44 88 44 04 60 83 c2 01 48 83 c1 01 81 fa 00 01 00 00 75 c7}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_GVE_2147972261_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.GVE!MTB"
        threat_id = "2147972261"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 8b d2 44 33 5c 91 10 41 8b d7 45 8b c3 41 c1 c0 09 44 89 44 91 10 41 ff c7 41 83 ff 20 7c a8}  //weight: 1, accuracy: High
        $x_1_2 = {46 33 5c 91 10 41 c1 c3 09 44 89 5c 91 10 41 ff c7 41 83 ff 20 7c b4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BAA_2147974391_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BAA!MTB"
        threat_id = "2147974391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "Set objShell = CreateObject(\"WScript.Shell\")" ascii //weight: 2
        $x_2_2 = "objShell.Run \"\"\"%s\"\"\", 0, False" ascii //weight: 2
        $x_2_3 = {73 00 63 00 68 00 74 00 61 00 73 00 6b 00 73 00 20 00 2f 00 63 00 72 00 65 00 61 00 74 00 65 00 20 00 2f 00 74 00 6e 00 20 00 22 00 [0-15] 22 00 20 00 2f 00 74 00 72 00 20 00 22 00 77 00 73 00 63 00 72 00 69 00 70 00 74 00 2e 00 65 00 78 00 65 00 20 00 2f 00 2f 00 42 00 20 00 2f 00 2f 00 4e 00 6f 00 6c 00 6f 00 67 00 6f 00 20 00 22 00 5c 00 22 00 25 00 73 00 5c 00 22 00 22 00 22 00 20 00 2f 00 73 00 63 00 20 00 6f 00 6e 00 6c 00 6f 00 67 00 6f 00 6e 00 20 00 2f 00 72 00 6c 00 20 00 68 00 69 00 67 00 68 00 65 00 73 00 74 00 20 00 2f 00 66 00}  //weight: 2, accuracy: Low
        $x_2_4 = {73 63 68 74 61 73 6b 73 20 2f 63 72 65 61 74 65 20 2f 74 6e 20 22 [0-15] 22 20 2f 74 72 20 22 77 73 63 72 69 70 74 2e 65 78 65 20 2f 2f 42 20 2f 2f 4e 6f 6c 6f 67 6f 20 22 5c 22 25 73 5c 22 22 22 20 2f 73 63 20 6f 6e 6c 6f 67 6f 6e 20 2f 72 6c 20 68 69 67 68 65 73 74 20 2f 66}  //weight: 2, accuracy: Low
        $x_2_5 = "cmd.exe /c timeout /t 1 /nobreak && del /f /q \"%s\"" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_QuasarRAT_AA_2147977486_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.AA!MTB"
        threat_id = "2147977486"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = "/sc ONLOGON /delay 0001:00 /f" ascii //weight: 8
        $x_2_2 = "/create /tn WindowsUpdateService_check /tr" ascii //weight: 2
        $x_6_3 = {5f 00 32 00 30 00 32 00 36 00 30 00 38 00 32 00 34 00 5f 00 30 00 37 00 [0-5] 5f 00 [0-20] 2e 00 65 00 78 00 65 00}  //weight: 6, accuracy: Low
        $x_6_4 = {5f 32 30 32 36 30 38 32 34 5f 30 37 [0-5] 5f [0-20] 2e 65 78 65}  //weight: 6, accuracy: Low
        $x_4_5 = "/sc MINUTE /mo 30 /f" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 2 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_QuasarRAT_BA_2147980887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BA!MTB"
        threat_id = "2147980887"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8d 14 30 41 03 d0 41 33 d3 c1 ca 10 03 ca 41 03 ca 03 cb 33 ce c1 c9 14 03 c1 03 c6 41 03 c0 44 8b 44 24 3c 8b f8 89 04 24}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BB_2147980900_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BB!MTB"
        threat_id = "2147980900"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {46 0f b6 04 38 42 8d 0c d5 00 00 00 00 48 8b d7 41 ff c2 48 d3 ea 41 32 d0 88 94 05 ?? ?? ?? ?? ff c0 41 83 fa 08 7c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BC_2147980901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BC!MTB"
        threat_id = "2147980901"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4c 33 4e 18 49 8b c8 49 33 ca 48 89 4e 08 4b 8d 3c 92 49 8b c9 49 c1 e2 11 48 33 ca 49 c1 c9 13 4d 33 c2 48 c1 cf 39 48 89 0e 4c 89 46 10 4c 89 4e 18 48 3b c3}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BC_2147980901_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BC!MTB"
        threat_id = "2147980901"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {66 0f fe cf c4 e2 39 45 d0 66 0f 72 e1 04 66 0f 72 f1 04 66 0f fa f9 66 0f 6e c9 c4 e2 29 45 c7 0f 57 c2 66 0f 6e d2 66 0f 62 d1 66 41 0f 38 00 c3 66 0f 6e c8 0f 57 c3 66 0f 6e da 0f 57 c5 66 41 0f 6e e8 0f 57 c6 66 41 0f 6e f0 66 42 0f 7e 84 14}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BK_2147983080_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BK!MTB"
        threat_id = "2147983080"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_2 = "77.239.124.181" ascii //weight: 1
        $x_1_3 = "!kill" ascii //weight: 1
        $x_1_4 = "using encrypt then mac" ascii //weight: 1
        $x_1_5 = "swag.%s.exe" ascii //weight: 1
        $x_1_6 = "!selfrep" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BM_2147984612_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BM!MTB"
        threat_id = "2147984612"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {4d 8b cc 41 0f b6 c2 4d 8b c1 4d 2b c4 6b d0 07 41 83 e0 0f 41 ff c2 80 c2 03 43 32 54 38 e8 41 30 11 49 ff c1 44 3b d6 72}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_QuasarRAT_BN_2147985812_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QuasarRAT.BN!MTB"
        threat_id = "2147985812"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QuasarRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {66 0f fe eb 66 0f fe c3 66 0f fe f3 66 44 0f fe d3 66 44 0f db d7 66 0f db f7 66 44 0f 67 d6 66 0f db c7 66 0f db ef 66 0f 67 c5 66 44 0f 67 d0 66 44 0f ef 54 05 d0 66 44 0f 7f 54 05 d0}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

