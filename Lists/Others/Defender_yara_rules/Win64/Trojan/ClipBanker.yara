rule Trojan_Win64_ClipBanker_Z_2147795870_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.Z!MTB"
        threat_id = "2147795870"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "lt_value_clipperdefault_value_clP" ascii //weight: 1
        $x_1_2 = "bitcoincash:qrtq07jfhk39j6ydd9fc5ya30ndkka4sku9cf6wsq90" ascii //weight: 1
        $x_1_3 = "default_value_clippert1LBf6zWdVYz9oN1Puctivrt8CLk6kburAP" ascii //weight: 1
        $x_1_4 = "MicrosoftWindowsStart MenuProgramsStartupupdater.lnk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_DG_2147809231_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.DG!MTB"
        threat_id = "2147809231"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 83 ec 30 48 8b f9 49 8b f0 48 8b 49 10 4c 8b 47 18 49 8b c0 48 2b c1 48 3b f0 77 3f 48 89 5c 24 40 48 8d 04 31 48 89 47 10 48 8b c7 49 83 f8 10 72 03}  //weight: 10, accuracy: High
        $x_3_2 = "Application Data\\Clipper" ascii //weight: 3
        $x_3_3 = "BTC Clipper.pdb" ascii //weight: 3
        $x_3_4 = "bitcoincash|bchreg|bchtest" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_DG_2147809231_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.DG!MTB"
        threat_id = "2147809231"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[13][a-km-zA-HJ-NP-Z1-9]{25,34}" ascii //weight: 3
        $x_3_2 = "APPDATA" ascii //weight: 3
        $x_3_3 = "\\Windowslib.exe" ascii //weight: 3
        $x_3_4 = "3E9FtiBAwPxbFfmhw7bNMfmSysrbcKgXNC" ascii //weight: 3
        $x_3_5 = "HidenProces.pdb" ascii //weight: 3
        $x_3_6 = "-foobar" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AHL_2147817574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AHL!MTB"
        threat_id = "2147817574"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {31 06 01 1e 48 83 c6 04 ff c9 eb 0f 00 85 c9 74}  //weight: 1, accuracy: Low
        $x_1_2 = {8a 06 48 ff c6 88 07 48 ff c7 bb 02 00 00 00 00 d2 75 [0-9] 73}  //weight: 1, accuracy: Low
        $x_1_3 = {8b 45 f4 ff c0 89 45 f4 81 7d f4 80 00 00 00 74 ?? 8b 45 10 89 83 c3 18 33 18 ff 45 10 48 ff c3 eb}  //weight: 1, accuracy: Low
        $x_1_4 = {fe 0f 48 ff c7 ff c9 75}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_A_2147829073_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.A!MTB"
        threat_id = "2147829073"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b ca 48 c1 e9 ?? 48 33 ca 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 0f af c8 48 8b c1 48 c1 e8 ?? 32 c1 0f b6 c8 66 42 33 4c 44 30 48 8d 44 24 70 48 83 7d 88 ?? 48 0f 47 44 24 70 66 42 89 0c 40 49 ff c0 49 83 f8 08 72 89}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_A_2147829073_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.A!MTB"
        threat_id = "2147829073"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 be 15 7c 4a 7f b9 79 37 9e 48 bf 53 ec 85 1a fe b9 ce c4 49 ba 12 d0 8f 4c ad 3a 6b 2b}  //weight: 20, accuracy: High
        $x_10_2 = {48 83 bd 18 01 00 00 07 48 0f 47 95 00 01 00 00 89 44 24 28 48 89 4c 24 20 41 b9 01 00 00 00 45 33 c0 48 8b 4c 24 50 41 ff d2 48 8b 4c 24 50 ff 55 48}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_A_2147829073_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.A!MTB"
        threat_id = "2147829073"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\b[A-Z0-9]{56}" wide //weight: 1
        $x_1_2 = "\\bt1[0-9A-z]{33}" wide //weight: 1
        $x_1_3 = "\\baddr1[a-z0-9]+" wide //weight: 1
        $x_1_4 = "\\b0x[a-fA-F0-9]{40}" wide //weight: 1
        $x_1_5 = "\\bT[a-zA-Z0-9]{28,33}" wide //weight: 1
        $x_1_6 = "\\b(bnb)([a-z0-9]{39})" wide //weight: 1
        $x_1_7 = "\\bltc1[a-z0-9]{39,59}" wide //weight: 1
        $x_1_8 = "\\bA[A-Z][1-9A-z]{32,34}" wide //weight: 1
        $x_1_9 = "\\bronin:[a-fA-F0-9]{40}" wide //weight: 1
        $x_1_10 = "\\bX[1-9A-HJ-NP-Za-km-z]{33}" wide //weight: 1
        $x_1_11 = "\\b1[a-km-zA-HJ-NP-Z1-9]{25,35}" wide //weight: 1
        $x_1_12 = "\\b3[a-km-zA-HJ-NP-Z1-9]{25,35}" wide //weight: 1
        $x_1_13 = "\\b[M][a-km-zA-HJ-NP-Z1-9]{26,33}" wide //weight: 1
        $x_1_14 = "\\b[L][a-km-zA-HJ-NP-Z1-9]{26,33}" wide //weight: 1
        $x_1_15 = "\\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}" wide //weight: 1
        $x_1_16 = "\\bD{1}[5-9A-HJ-NP-U]{1}[1-9A-HJ-NP-Za-km-z]{32}" wide //weight: 1
        $x_1_17 = "\\b((bitcoincash|bchreg|bchtest):)?(q|p)[a-z0-9]{41}" wide //weight: 1
        $x_1_18 = "\\br[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]{24,34}" wide //weight: 1
        $x_1_19 = "steamcommunity[.]com/tradeoffer/new/[?]partner=[0-9]{9}&token=[A-z0-9_]{8}" wide //weight: 1
        $x_1_20 = "\\b(bc(0([ac-hj-np-z02-9]{39}|[ac-hj-np-z02-9]{59})|1[ac-hj-np-z02-9]{8,87}))" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_EB_2147831521_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.EB!MTB"
        threat_id = "2147831521"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "md2WithRSAEncryption" ascii //weight: 1
        $x_1_2 = "WsP/Vycd5eiHgC0WhpYMwskAjWF6ha5cQ1zwNEheUy0=" ascii //weight: 1
        $x_1_3 = "Please Select Bot" ascii //weight: 1
        $x_1_4 = "Si-paling-umberela\\Growtopia MultiBot" ascii //weight: 1
        $x_1_5 = "project-umbrella.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_RA_2147831522_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.RA!MTB"
        threat_id = "2147831522"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Realtek.exe" ascii //weight: 1
        $x_1_2 = "(bc1)[a-zA-HJ-NP-Z0-9]{39}$" ascii //weight: 1
        $x_1_3 = "bnb1[0-9a-zA-Z]{38}$)" ascii //weight: 1
        $x_1_4 = "ltc1[0-9A-z]{39}$)" ascii //weight: 1
        $x_1_5 = "addr1q[0-9a-zA-Z]{97}" ascii //weight: 1
        $x_1_6 = "cosmos1[0-9a-zA-Z]{38}$)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_B_2147835156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.B!MTB"
        threat_id = "2147835156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {66 83 f8 62 75 74 0f b7 43 02 66 83 f8 63 75 43 66 83 7b 04 31 0f 85 d4 00 00 00 0f b7 43 06 66 83 f8 71 75 12 48 8d 05 14 46 00 00 48 8b 5c 24 30 48 83 c4 20 5f c3}  //weight: 2, accuracy: High
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_E_2147836288_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.E!MTB"
        threat_id = "2147836288"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 9c 24 ?? 00 00 00 48 8b 8c 24 ?? 00 00 00 48 c7 84 24 ?? 00 00 00 00 00 00 00 44 0f 11 bc 24 ?? 00 00 00 31 c0 e8 ?? 04 f4 ff 48 89 84 24 ?? 00 00 00 48 89 5c 24 ?? 48 8d 05 ?? ae 03 00 bb 22 00 00 00 e8 ?? 9c ff ff 48 89 84 24 c0 00 00 00 48 8b 5c 24 ?? 48 8b 8c 24 ?? 00 00 00 48 8b 7c 24 ?? 48 8b 84 24 ?? 00 00 00 0f 1f 44 00 00 e8 ?? 63 fa ff 48 85 c0 7c}  //weight: 2, accuracy: Low
        $x_1_2 = "SetClipboardData" ascii //weight: 1
        $x_1_3 = "0x[a-fA-F0-9]{40}" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_F_2147837509_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.F!MTB"
        threat_id = "2147837509"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 85 a0 04 00 00 c7 85 84 04 00 00 00 00 00 00 48 8d 0d 28 6b 1c 00 e8 e8 57 fc ff 48 8d 15 39 6f 15 00 48 8d 4d 08 e8 c5 24 fc ff 90 48 8d 15 58 6f 15 00 48 8d 4d 48 e8 b4 24 fc ff 90 ba 58 00 00 00 48 8d 8d 90 00 00 00 e8 c8 49 fc ff 41 b8 01 00 00 00 48 8d 15 68 6f 15 00 48 8d 8d 90 00 00 00 e8 ed 29 fc ff 90 ba 58 00 00 00 48 8d 8d 10 01 00 00 e8 9d 49 fc ff 41 b8 01 00 00 00 48 8d 15 5d 6f 15 00 48 8d 8d 10 01 00 00 e8 c2 29 fc ff}  //weight: 2, accuracy: High
        $x_2_2 = {ff 15 6f 7f 1c 00 ff c0 48 98 48 8b d0 b9 40 00 00 00 ff 15 2d 7f 1c 00 48 89 45 28 48 8b 4d 28 ff 15 37 7f 1c 00 48 89 45 68 48 8b 55 48 48 8b 4d 68 ff 15 35 7f 1c 00 48 8b 4d 28 ff 15 13 7f 1c 00 33 c9 ff 15 3b 83 1c 00 ff 15 45 83 1c 00 48 8b 55 28 b9 01 00 00 00 ff 15 16 83 1c 00 ff 15 18 83 1c 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_G_2147837511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.G!MTB"
        threat_id = "2147837511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34})src\\main.rs" ascii //weight: 2
        $x_2_2 = "D{1}[5-9A-HJ-NP-U]{1}[1-9A-HJ-NP-Za-km-z]{32}" ascii //weight: 2
        $x_2_3 = "0x[a-fA-F0-9]{40}" ascii //weight: 2
        $x_2_4 = "[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}" ascii //weight: 2
        $x_2_5 = "[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}" ascii //weight: 2
        $x_2_6 = "X[1-9A-HJ-NP-Za-km-z]{33}" ascii //weight: 2
        $x_2_7 = "r[0-9a-zA-Z]{24,34}" ascii //weight: 2
        $x_2_8 = "nothingbc1BTC" ascii //weight: 2
        $x_2_9 = "BTCDOGEETCLTCXMRDASHRIPPLEbnbBNBaddr1ADATTRXtZCASHdefault_value_clipper]" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_H_2147837856_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.H!MTB"
        threat_id = "2147837856"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34})src\\main.rs" ascii //weight: 2
        $x_2_2 = "D{1}[5-9A-HJ-NP-U]{1}[1-9A-HJ-NP-Za-km-z]{32}" ascii //weight: 2
        $x_2_3 = "0x[a-fA-F0-9]{40}" ascii //weight: 2
        $x_2_4 = "[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}" ascii //weight: 2
        $x_2_5 = "[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}" ascii //weight: 2
        $x_2_6 = "X[1-9A-HJ-NP-Za-km-z]{33}" ascii //weight: 2
        $x_2_7 = "r[0-9a-zA-Z]{24,34}" ascii //weight: 2
        $x_2_8 = "nothingbc1" ascii //weight: 2
        $x_2_9 = "bnbaddr1Ttdefault_value_clipper]" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_BI_2147838100_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.BI!MTB"
        threat_id = "2147838100"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {34 22 41 80 f0 22 41 80 f1 22 88 44 24 21 33 db 44 88 44 24 24 b1 4e 44 88 4c 24 25 80 f1 22 88 5c 24 28 b2 4b 88 4c 24 22 80 f2 22 48 8d 44 24 21 41 b2 47 88 54 24 23}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_J_2147839034_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.J!MTB"
        threat_id = "2147839034"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 4c 24 38 48 89 44 24 40 48 8d 44 24 38 48 89 44 24 60 c6 44 24 27 03}  //weight: 2, accuracy: High
        $x_2_2 = {48 89 44 24 48 48 89 5c 24 50 48 89 4c 24 58 48 89 7c 24 28 48 89 74 24 30 c6 44 24 27 01 48 8b 54 24 60 48 8b 02}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_K_2147839989_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.K!MTB"
        threat_id = "2147839989"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f be 00 88 41 78 8b d0 48 8d 0d 7b 04 03 00 e8 f2 99 00 00 0f be 4b 78 48 85 c0 8b c1 75}  //weight: 2, accuracy: High
        $x_2_2 = "\\stub\\x64\\Release\\stub.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_L_2147840499_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.L!MTB"
        threat_id = "2147840499"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 89 d1 e8 ?? ?? ?? 00 48 89 44 24 28 49 8d 34 04 48 83 f8 0f 76}  //weight: 2, accuracy: Low
        $x_2_2 = "\\b(0x[a-fA-F0-9]{40})" ascii //weight: 2
        $x_2_3 = "\\b(([13]|bc1)[A-HJ-NP-Za-km-z1-9]{27,34})" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_O_2147841132_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.O!MTB"
        threat_id = "2147841132"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {b8 00 5e d0 b2 e8 f0 cd ce ff 90 e8 6a 2e ef ff 48 89 44 24 40 48 89 5c 24 28 e8 fb 6e ff ff 48 89 c1 48 89 df 48 8b 44 24 40 48 8b 5c 24 28 e8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_RE_2147841708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.RE!MTB"
        threat_id = "2147841708"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "3MpVeUMobZnoAKRDQvRK7WoV8kPSFCEQjk" ascii //weight: 1
        $x_1_2 = "bc1qn64vxw3m8ge992jpfklvv4e2jq7k34zw9r9nld" ascii //weight: 1
        $x_1_3 = "LNoffeuYXZDWuq5oLQjugsubiFD57HAVMZ" ascii //weight: 1
        $x_1_4 = "BitcoinClipboardMalware-1-master\\btcclipboard\\x64\\Release\\avery.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_R_2147841906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.R!MTB"
        threat_id = "2147841906"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 15 d7 21 00 00 48 8d 8d 40 02 00 00 ff 15 ?? ?? 00 00 48 8d 15 ?? 21 00 00 48 8b f8 48 8d 8d 40 03 00 00 ff 15 ?? 1f 00 00 8b 8d 34 01 00 00 48 8b f0 ff c1 48 63 c9 e8 ?? 01 00 00 4c 63 85 34 01 00 00 4d 8b ce ba 01 00 00 00 48 8b c8 48 8b d8 ff 15 ?? 1f 00 00 4c 63 85 34 01 00 00 4c 8b cf ba 01 00 00 00 48 8b cb ff 15 7d 1f 00 00 48 8b cf ff 15}  //weight: 2, accuracy: Low
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_S_2147842196_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.S!MTB"
        threat_id = "2147842196"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 5c 24 48 48 8b 4c 24 50 48 c7 44 24 48 00 00 00 00 44 0f 11 7c 24 50 31 c0 e8 6b f1 f6 ff e8 06 87 fc ff 48 89 44 24 40 48 89 5c 24 28 48 8b 4c 24 20 48 39 cb 75 27}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AJ_2147842229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AJ!MTB"
        threat_id = "2147842229"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}" ascii //weight: 2
        $x_2_2 = "GetClipboardSequenceNumber" ascii //weight: 2
        $x_2_3 = "SetClipboardData" ascii //weight: 2
        $x_2_4 = "GetClipboardData" ascii //weight: 2
        $x_2_5 = "EmptyClipboard" ascii //weight: 2
        $x_2_6 = "&& exit" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_I_2147842979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.I!MTB"
        threat_id = "2147842979"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 4c 24 30 4c 89 44 24 48 48 89 7c 24 38 41 0f b6 0c 13 41 31 c9 41 0f b6 d9 31 c0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_C_2147844640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.C!MTB"
        threat_id = "2147844640"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 81 ec 70 02 00 00 48 8d 6c 24 20 48 8d 0d 41 95 13 00 e8 0b ba ff ff ba 20 00 00 00 48 8d 0d 68 78 12 00 e8 e0 88 ff ff 48 8d 15 d4 18 0f 00 48 8d 8d 50 01 00 00 e8 9b 9c ff ff 90}  //weight: 2, accuracy: High
        $x_2_2 = "\\Clipez\\x64\\Debug\\Clipez.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_C_2147844640_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.C!MTB"
        threat_id = "2147844640"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {33 c9 ff 15 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? b9 01 00 00 00 ff 15 ?? ?? ?? ?? 48 8b d8 48 85 c0 0f 84 ?? ?? ?? ?? 48 8b c8 ff 15 ?? ?? ?? ?? 48 85 c0 0f 84}  //weight: 3, accuracy: Low
        $x_3_2 = "0x581A6F88f87522c69662C75e76253f060C50b198" ascii //weight: 3
        $x_2_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_N_2147846841_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.N!MTB"
        threat_id = "2147846841"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Update.exe" ascii //weight: 2
        $x_2_2 = "LOCALAPPDATA" ascii //weight: 2
        $x_2_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
        $x_2_4 = "(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}$" ascii //weight: 2
        $x_2_5 = "0x[a-fA-F0-9]{40}$" ascii //weight: 2
        $x_2_6 = "[LM][a-km-zA-HJ-NP-Z1-9]{26,33}$" ascii //weight: 2
        $x_2_7 = "[4|8]([0-9]|[A-B])(.){93}" ascii //weight: 2
        $x_2_8 = "T[A-Za-z1-9]{33}" ascii //weight: 2
        $x_1_9 = "SetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_U_2147846916_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.U!MTB"
        threat_id = "2147846916"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 83 ec 20 48 89 6c 24 18 48 8d 6c 24 18 48 8d 05 65 a2 01 00 0f 1f 44 00 00 e8 ?? ?? f2 ff 48 89 44 24 10 bb 01 00 00 00 e8 ?? ?? f8 ff 31 c0 48 8d 1d 4b 8f 03 00 0f 1f 00 e8 ?? ?? f5 ff 31 c0 48 8d 1d 42 8f 03 00 e8 ?? ?? f5 ff 48 8b 44 24 10 e8 ?? ?? f8 ff 48 8b 6c 24 18 48 83 c4 20}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AC_2147847635_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AC!MTB"
        threat_id = "2147847635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b c1 89 05 ?? ?? ?? ?? eb ?? 8b 44 24 ?? 99 83 e2 03 03 c2 83 e0 03 2b c2 8b 0d ?? ?? ?? ?? 03 c8 8b c1 89 44 24 ?? 8b 44 24 ?? 8b 0d ?? ?? ?? ?? 0b c8 8b c1 89 05 ?? ?? ?? ?? 33 d2 8b 44 24 ?? b9 03 00 00 00 f7 f1 8b 0d ?? ?? ?? ?? 03 c8 8b c1 89 44 24 ?? 0f be 05 ?? ?? ?? ?? 85 c0 75}  //weight: 1, accuracy: Low
        $x_1_2 = "Nsu2OdiwodOs2" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AC_2147847635_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AC!MTB"
        threat_id = "2147847635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Go build ID:" ascii //weight: 1
        $x_1_2 = "EH0zSVneZPSuFR11BlR9YppQTVDbh5+16AmcJi4g1z4=" ascii //weight: 1
        $x_1_3 = "GetClipboardData" ascii //weight: 1
        $x_1_4 = "SetClipboardData" ascii //weight: 1
        $x_1_5 = "U7HVewhFgAU7MPSD9EqL9641UbAvyhUE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AC_2147847635_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AC!MTB"
        threat_id = "2147847635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Copy event detected at {0} (UTC)!" wide //weight: 1
        $x_1_2 = "Clipboard Active Window:" wide //weight: 1
        $x_1_3 = "Clipboard Content:" wide //weight: 1
        $x_1_4 = "WM_CLIPBOARDUPDATE" ascii //weight: 1
        $x_1_5 = "SharpClipboard.exe" ascii //weight: 1
        $x_1_6 = "ClipboardNotification" ascii //weight: 1
        $x_1_7 = "AddClipboardFormatListener" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_RPX_2147848710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.RPX!MTB"
        threat_id = "2147848710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {88 45 a2 48 63 c3 0f b6 0c 30 0f b6 c1 34 65 02 c1 88 45 a3 8d 53 02 48 63 c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_W_2147851022_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.W!MTB"
        threat_id = "2147851022"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 05 ce 9b 03 00 48 83 f8 2a 72 ?? 48 83 f8 10 48 c7 05 ?? ?? ?? ?? 2a 00 00 00 48 8b de 48 8d 15 ?? ?? ?? ?? 48 0f 43 1d 8f 9b 03 00 41 b8 2a 00 00 00 48 8b cb e8}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_X_2147851269_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.X!MTB"
        threat_id = "2147851269"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Monero address detected in clipboard" ascii //weight: 2
        $x_2_2 = "Litecoin address detected in clipboard" ascii //weight: 2
        $x_2_3 = "Bitcoin address detected in clipboard" ascii //weight: 2
        $x_2_4 = "Ethereum address detected in clipboard" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_PAAY_2147853148_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.PAAY!MTB"
        threat_id = "2147853148"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 bb 32 c9 bf 4b 49 c1 cb 14 49 f7 d3 8b 4f fc 33 cb 41 8b c3 45 8b c3 c1 c1 02 4f 8d 94 d8 2c 75 30 f8 4c 8d 0c 45 3e 95 2c a9 0f c9 4a 8d 14 95 82 3a 14 9a 49 c1 f0 53 41 50 f7 d9 81 e9 18 a4 35 8f 48 c1 24 24 f6 48 c1 f0 6a 48 01 1c 24 41 81 ca 1c e7 08 b0 f6 da 49 0f c1 c3 31 0c 24 4d 2b ca 5b 49 f7 da 41 f6 db}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_GPAB_2147905961_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.GPAB!MTB"
        threat_id = "2147905961"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {0f b6 3d 89 a9 20 00 31 fe 40 88 34 18 48 ff c3}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AZ_2147906965_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AZ!MTB"
        threat_id = "2147906965"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "AutoLaunch_7KO45DE4T5F6OJG6NFJP4" ascii //weight: 2
        $x_1_2 = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6lengthEv" ascii //weight: 1
        $x_1_3 = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEixEy" ascii //weight: 1
        $x_1_4 = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6substrEyy" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NC_2147912886_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NC!MTB"
        threat_id = "2147912886"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 08 48 8b 8c 24 b8 00 00 00 48 89 48 08 48 c7 40 10 00 00 00 00 48 c7 40 18 3f 00 0f 00 48 8b 8c 24 b0 00 00 00 48 89 48 20 48 8b 0d 2b bb 0a 00 48 89 c3 bf 05 00 00 00 48 89 c8 48 89 f9}  //weight: 2, accuracy: High
        $x_1_2 = {48 8b 8c 24 c0 00 00 00 48 8b 11 48 89 10 48 8b 94 24 a8 00 00 00 48 89 50 08 48 c7 40 10 00 00 00 00 48 c7 40 18 01 00 00 00 48 8b 94 24 a0 00 00 00 48 89 50 20 48 8b 54 24 38 48 c1 e2 03 48 89 50 28 48 8b 15 a4 ba 0a 00}  //weight: 1, accuracy: High
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AY_2147913349_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AY!MTB"
        threat_id = "2147913349"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}$" ascii //weight: 2
        $x_2_2 = "(?:^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$)" ascii //weight: 2
        $x_2_3 = "(?:^0x[a-fA-F0-9]{40}$)" ascii //weight: 2
        $x_2_4 = "(?:^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$)" ascii //weight: 2
        $x_2_5 = "(?:^r[0-9a-zA-Z]{33}$)" ascii //weight: 2
        $x_2_6 = "Silent Miner.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_GTT_2147928253_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.GTT!MTB"
        threat_id = "2147928253"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "XMRbnb1BNB" ascii //weight: 2
        $x_2_2 = "TRX0x3fETC0xETHt1ZECbc113BTC-_TON" ascii //weight: 2
        $x_2_3 = "bitcoincash|bchreg|bchtest" ascii //weight: 2
        $x_1_4 = "CreateMutex" ascii //weight: 1
        $x_1_5 = "GetClipboardData" ascii //weight: 1
        $x_1_6 = "SetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_ACA_2147928356_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.ACA!MTB"
        threat_id = "2147928356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 55 c0 48 89 45 c8 eb 0b 48 8d 4d 30 e8 ?? ?? ?? ?? eb 38 48 8b 55 c0 48 8b 4d c8 e8 ?? ?? ?? ?? 48 89 55 b0 48 89 45 b8 eb 00 48 8b 55 b0 48 8b 4d b8 31 c0 41 88 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AUJ_2147932197_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AUJ!MTB"
        threat_id = "2147932197"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {30 8c 24 ea 00 00 00 30 8c 24 eb 00 00 00 30 8c 24 ec 00 00 00 30 8c 24 ed 00 00 00 30 8c 24 ee 00 00 00 30 8c 24 ef 00 00 00 32 d1 88 94 24 f0 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = "ChromiumData.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_WQ_2147940103_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.WQ!MTB"
        threat_id = "2147940103"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/panel/gate.php" ascii //weight: 1
        $x_1_2 = "Monitoring clipboard for cryptocurrency addresses" ascii //weight: 1
        $x_1_3 = "wallet. Replacing " ascii //weight: 1
        $x_1_4 = "[INFO] tor.exe found, skipping download" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_ACL_2147941665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.ACL!MTB"
        threat_id = "2147941665"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8b 4c 24 38 48 8d 44 24 30 48 8d 15 06 9d 01 00 44 8b cb 45 33 c0 89 5c 24 28 48 89 44 24 20 ff 15 ?? ?? ?? ?? 48 8b 4c 24 38 ff 15 ?? ?? ?? ?? b9 50 c3 00 00 ff 15}  //weight: 3, accuracy: Low
        $x_2_2 = {40 53 48 83 ec 40 4c 8d 05 33 9d 01 00 ba 01 00 00 00 33 c9 ff 15 ?? ?? ?? ?? 48 8b d8 48 85 c0}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NJA_2147942816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NJA!MTB"
        threat_id = "2147942816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Diamotrix" ascii //weight: 2
        $x_1_2 = "TWbAkXq2SupYU6umEVMvxWhAA7t8LyLWJD" ascii //weight: 1
        $x_1_3 = "0x2291d605f6fd3e7e3974d75f7c1cef36aa8e8e3a" ascii //weight: 1
        $x_1_4 = "\\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\\b" ascii //weight: 1
        $x_1_5 = "\\bbitcoincash:[a-zA-HJ-NP-Z0-9]{26,42}\\b" ascii //weight: 1
        $x_1_6 = "1H27c3wZzSebHCYVhfjy4334jFdyM5kHsB" ascii //weight: 1
        $x_1_7 = "GetClipboardData" ascii //weight: 1
        $x_1_8 = "SetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NJB_2147942834_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NJB!MTB"
        threat_id = "2147942834"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "Diamotrix" ascii //weight: 2
        $x_1_2 = "bbitcoincash" ascii //weight: 1
        $x_1_3 = {4c 8b c3 33 d2 48 8b c6 48 f7 77 ?? 42 8a 04 0a 32 04 31 41 88 04 30 48 ff c6 48 3b 74 24}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ClipBanker_NJC_2147942850_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NJC!MTB"
        threat_id = "2147942850"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
        $x_1_2 = "\\bbitcoincash:[a-zA-HJ-NP-Z0-9]{26,42}\\b" ascii //weight: 1
        $x_1_3 = "GetClipboardData" ascii //weight: 1
        $x_1_4 = "SetClipboardData" ascii //weight: 1
        $x_1_5 = "\\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\\b" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SX_2147943594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SX!MTB"
        threat_id = "2147943594"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ba 01 00 00 00 33 c9 ff 15 ?? ?? ?? ?? 48 8b d8 48 85 c0 74 ?? ff 15 ?? ?? ?? ?? 3d b7 00 00 00 75 ?? 48 8b cb}  //weight: 10, accuracy: Low
        $x_10_2 = {b9 01 00 00 00 ff 15 ?? ?? ?? ?? 48 8b f8 48 85 c0 74 ?? 48 8b c8 ff 15 ?? ?? ?? ?? 48 85 c0 74 0c 48 8b cf 48 8b f0 ff 15}  //weight: 10, accuracy: Low
        $x_5_3 = "drvoptimcxsq" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_GVA_2147947613_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.GVA!MTB"
        threat_id = "2147947613"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 20
        $x_3_2 = "fmt_bitcoin" ascii //weight: 3
        $x_3_3 = "fmt_ethereum" ascii //weight: 3
        $x_3_4 = "fmt_tron" ascii //weight: 3
        $x_3_5 = "fmt_monero" ascii //weight: 3
        $x_3_6 = "fmt_ripple" ascii //weight: 3
        $x_3_7 = "fmt_cardano" ascii //weight: 3
        $x_3_8 = "fmt_litecoin" ascii //weight: 3
        $x_3_9 = "fmt_dogecoin" ascii //weight: 3
        $x_3_10 = "fmt_solana" ascii //weight: 3
        $x_3_11 = "fmt_cosmos" ascii //weight: 3
        $x_3_12 = "fmt_terra" ascii //weight: 3
        $x_3_13 = "fmt_polkadot" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((10 of ($x_3_*))) or
            ((1 of ($x_20_*) and 3 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ClipBanker_GVC_2147947614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.GVC!MTB"
        threat_id = "2147947614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {33 c9 ff 15 89 39 02 00 85 c0 0f 84 25 03 00 00 b9 01 00 00 00 ff 15 7e 39 02 00 48 8b d8 48 85 c0 0f 84 07 03 00 00 48 8b c8 ff 15 21 36 02 00 48 85 c0 0f 84 f5 02 00 00}  //weight: 2, accuracy: High
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NITF_2147949029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NITF!MTB"
        threat_id = "2147949029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4c 0f 44 fd ff 15 49 1e 00 00 48 8b 5f 30 48 8d 15 8e 22 00 00 48 8b c8 ff 15 55 1e 00 00 48 8b d3 48 c7 c1 ff ff ff ff ff d0 8b 57 50 41 b9 40 00 00 00 41 b8 00 30 00 00 49 8b cc ff 15 09 1e 00 00 48 8b f0 48 85 c0 75 28 4d 85 ff 0f 84 8d 00 00 00 8b 57 50 33 c9 41 b9 40 00 00 00 41 b8 00 30 00 00 ff 15 e1 1d 00 00 48 8b f0 48 85 c0 74 6e 44 8b 47 54 49 8b d6 48 8b ce 48 89 77 30 e8 b9 14 00 00 66 3b 6f 06 73 2a 48 8d 9f 1c 01 00 00 90 8b 13 8b 4b f8 49 03 d6 44 8b 43 fc 48 03 ce e8 97 14 00 00 0f b7 47 06 48 8d 5b 28 ff c5 3b e8 7c de}  //weight: 2, accuracy: High
        $x_1_2 = {48 8d 40 04 0f b6 48 0c 32 08 88 48 10 0f b6 48 0d 32 48 01 88 48 11 0f b6 48 0e 32 48 02 88 48 12 0f b6 48 0f 32 48 03 88 48 13 48 83 ea 01 75 cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NKA_2147952238_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NKA!MTB"
        threat_id = "2147952238"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "b(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,42}\\b" ascii //weight: 2
        $x_1_2 = "b0x[a-fA-F0-9]{40}\\b" ascii //weight: 1
        $x_1_3 = "b(L|M)[a-zA-HJ-NP-Z0-9]{26,34}\\b" ascii //weight: 1
        $x_1_4 = "DT6aiXkYdYGt7LcrJDkG4pbiJwDGcAb1Wy" ascii //weight: 1
        $x_1_5 = "1DgwPCJ2Tct51MRieFLg1mn2xMXEPacx9x" ascii //weight: 1
        $x_1_6 = "LXmzfNpNpKqiavz3MfcPowFk3ivCfqEgSk" ascii //weight: 1
        $x_1_7 = "SetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_PTY_2147952662_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.PTY!MTB"
        threat_id = "2147952662"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 8d 4c 24 ?? 48 83 7c 24 ?? 0f 48 0f 47 4c 24 ?? 4d 8b ce 49 83 7e 18 0f 76 ?? 4d 8b 0e 33 d2 48 8b c3 48 f7 f7 46 0f b6 0c 0a 44 32 0c 19 48 8b 4e 10 48 8b 56 18 48 3b ca 73 ?? 48 8d 41 01 48 89 46 10 48 8b c6 48 83 fa 0f 76 ?? 48 8b 06 44 88 0c 08 c6 44 08 01 00 eb ?? 45 33 c0 ba 01 00 00 00 48 8b ce e8 ?? ?? ?? ?? 48 ff c3 48 3b 5c 24 40 72}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MX_2147954635_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MX!MTB"
        threat_id = "2147954635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {85 c0 75 0b 48 83 c3 08 48 3b df 75 e6 33 c0 48 8b 5c 24 30 48 83 c4 20}  //weight: 1, accuracy: High
        $x_1_2 = "AudioHelper\\x64\\Release\\AudioHelper.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MX_2147954635_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MX!MTB"
        threat_id = "2147954635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "xv-clipper" ascii //weight: 1
        $x_1_2 = "main.getClipAddresses" ascii //weight: 1
        $x_1_3 = "$GetClipboardData" ascii //weight: 1
        $x_1_4 = "runMutexCheck" ascii //weight: 1
        $x_1_5 = "TelegramPayload" ascii //weight: 1
        $x_1_6 = "SendSeedNotification" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NR_2147956163_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NR!MTB"
        threat_id = "2147956163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 1d ee 07 20 00 48 8b 0d ef 07 20 00 31 c0 48 8d 3d 70 25 06 00 be 01 00 00 00 4c 8d 05 f4 78 06 00 41 b9 14 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = {48 8b 8c 24 c0 00 00 00 48 8b 09 48 89 08 48 8b 0d 08 fb 1f 00 48 89 c3 bf 01 00 00 00 48 89 c8 48 89 f9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NR_2147956163_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NR!MTB"
        threat_id = "2147956163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "bitcoincash" ascii //weight: 2
        $x_1_2 = "CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = "write to clipboard" ascii //weight: 1
        $x_1_4 = ".log" ascii //weight: 1
        $x_2_5 = "clipper.Run.(*Logger" ascii //weight: 2
        $x_1_6 = "steal" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_PGCB_2147956352_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.PGCB!MTB"
        threat_id = "2147956352"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 54 36 61 69 58 6b 59 64 59 47 74 37 4c 63 72 4a 44 6b 47 34 70 62 69 4a 77 44 47 63 41 62 31 57 79 00 00 00 00 00 00 44 52 41 52 4b 78 6d 68 42 75 44 4d 61 5a 57 73 72 4a 68 6e 67 77 79 6b 69 79 76 72 77 62 32 72 52 4a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MK_2147957211_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MK!MTB"
        threat_id = "2147957211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 83 7d 1f 0f 48 8d 55 07 48 8d 4d e7 48 0f 47 55 07 48 83 fe 0f 48 0f 47 cb 4c 3b 45 17}  //weight: 20, accuracy: High
        $x_15_2 = {48 8b d7 4c 8d 05 73 ac 02 00 83 e2 3f 48 8b cf 48 c1 f9 06 48 8d 14 d2 49 8b 0c c8 c6 44 d1 38 00}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MK_2147957211_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MK!MTB"
        threat_id = "2147957211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f 57 c9 66 0f 7f 8d ?? ?? ?? 00 4c 89 bd ?? ?? ?? 00 66 0f 7f 85 ?? ?? ?? 00 4c 8d 0d ?? 28 02 00 4c 8d 05}  //weight: 20, accuracy: Low
        $x_15_2 = "firefox.exe" ascii //weight: 15
        $x_10_3 = "browser.dll" ascii //weight: 10
        $x_5_4 = "--disable-http2 --use-spdy=off --disable-quic" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MK_2147957211_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MK!MTB"
        threat_id = "2147957211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 d1 f8 48 8d 58 01 b9 02 00 00 00 29 c1 83 e1 02 48 89 d8 49 b8 fd ff ff ff ff ff ff 7f 4c 21 c0 48 09 c8 48 89 da 4c 09 c2 48 21 c2 48 0f af d1 89 d8 83 e0 02}  //weight: 20, accuracy: High
        $x_10_2 = "GetClipboardSequenceNumber" ascii //weight: 10
        $x_5_3 = "GetClipboardData" ascii //weight: 5
        $x_3_4 = "SetClipboardData" ascii //weight: 3
        $x_2_5 = "EmptyClipboard" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MK_2147957211_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MK!MTB"
        threat_id = "2147957211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {49 b8 6d 50 d9 40 61 b5 f2 81 4d 21 c2 49 b8 92 af 26 bf 9e 4a 0d 7e 4c 21 c0 4c 09 d0 48 33 44 24 30 41 83 e6 02 49 09 c6 4c 0f af f1 49 01 d6}  //weight: 15, accuracy: High
        $x_10_2 = {89 ca 83 e2 03 0f b6 14 10 32 54 08 04 0f be d2 66 89 54 4c 60 48 ff c1 48 83 f9 30}  //weight: 10, accuracy: High
        $x_5_3 = "GetClipboardSequenceNumber" ascii //weight: 5
        $x_3_4 = "GetClipboardData" ascii //weight: 3
        $x_2_5 = "SetClipboardData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MK_2147957211_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MK!MTB"
        threat_id = "2147957211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 f7 d0 48 01 d0 48 0f af c1 44 89 f1 83 e1 02 4d 89 f0 49 83 f0 02 4d 29 f0 49 01 d0 4b 8d 14 00 48 f7 d2 4c 01 c2 48 09 ca}  //weight: 15, accuracy: High
        $x_10_2 = {0f be 54 08 04 41 89 c8 41 83 e0 03 46 0f be 04 00 41 89 d1 41 f7 d1 44 8d 14 55 01 00 00 00 45 8d 0c 51 41 ff c1}  //weight: 10, accuracy: High
        $x_5_3 = "GetClipboardSequenceNumber" ascii //weight: 5
        $x_3_4 = "SetClipboardData" ascii //weight: 3
        $x_2_5 = "OpenClipboard" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SXA_2147958138_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SXA!MTB"
        threat_id = "2147958138"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 89 2b 48 8d 15 ?? ?? ?? ?? 48 8d 8d c0 ?? ?? ?? ?? ?? ?? ?? ?? 48 8b d8 0f 57 c0 0f 11 45 98 4c 89 6d a8 4c 89 6d b0 41 b8 03}  //weight: 20, accuracy: Low
        $x_1_2 = "?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{39,59}" ascii //weight: 1
        $x_1_3 = "0x[a-fA-F0-9]{40}" ascii //weight: 1
        $x_1_4 = "\\Music" ascii //weight: 1
        $x_1_5 = "\\Videos" ascii //weight: 1
        $x_1_6 = "inetpub" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_KK_2147958202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.KK!MTB"
        threat_id = "2147958202"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {89 ca 83 e2 03 0f b6 14 10 32 54 08 04 0f be d2 66 89 54 4c ?? 48 ff c1 48 83 f9 67}  //weight: 20, accuracy: Low
        $x_2_2 = "GetClipboardSequenceNumber" ascii //weight: 2
        $x_1_3 = "GetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_KK_2147958202_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.KK!MTB"
        threat_id = "2147958202"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 ca 48 83 f2 fb 49 89 c8 49 83 c8 04 4c 21 c2 49 01 c0 41 89 c9 41 83 e1 03 46 0f b6 0c 08 46 32 0c 02 41 0f be d1 66 89 94 4c b0 00 00 00 48 ff c1 48 83 f9}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 4c 04 30 8d 50 13 21 ca 01 c1 83 c1 13 01 d2 29 d1 80 c1 da 88 4c 04 30 89 c1 83 e1 01 48 83 f0 01 48 8d 04 48 48 83 f8 0c}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AHE_2147958597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AHE!MTB"
        threat_id = "2147958597"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[DEBUG] Shellcode written to remote process" ascii //weight: 10
        $x_20_2 = "Master key decrypted via Reflective DLL Injection" ascii //weight: 20
        $x_30_3 = "[ChromeB] Detected ABE encryption, using Reflective DLL Injection..." ascii //weight: 30
        $x_40_4 = "[ChromeB] Wallet extraction completed. Found" ascii //weight: 40
        $x_50_5 = "[ChromeB] Keylogger thread stopped" ascii //weight: 50
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_A_2147959492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.A!AMTB"
        threat_id = "2147959492"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Oops! Your MBR are encrypted with AES military algorithm." ascii //weight: 1
        $x_1_2 = "To restore your MBR back, send 40$ in LTC or BTC to the wallets" ascii //weight: 1
        $x_1_3 = "Support in Ryze Joiner Server." ascii //weight: 1
        $x_1_4 = "If you restart your PC without submitting a key, it will be your last time using it." ascii //weight: 1
        $x_1_5 = "LTC address copied!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_PAB_2147964859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.PAB!MTB"
        threat_id = "2147964859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Build Clipper" ascii //weight: 1
        $x_1_2 = "Config copied to clipboard!" ascii //weight: 1
        $x_2_3 = "https://t.me/arcenusclipper" ascii //weight: 2
        $x_2_4 = "Pastebin Raw URL:" ascii //weight: 2
        $x_1_5 = "/sendMessage?chat_id=" ascii //weight: 1
        $x_2_6 = "/C ping 127.0.0.1 -n 3 > nul & del" ascii //weight: 2
        $x_1_7 = "wallcom.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_ARA_2147965958_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.ARA!MTB"
        threat_id = "2147965958"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "\\TrustWalletElectrumWallet.exe" ascii //weight: 5
        $x_5_2 = "\\clipboardService.exe" ascii //weight: 5
        $x_2_3 = "Executable copied to Startup folder" ascii //weight: 2
        $x_2_4 = "rf5vPy1HcJ227BfLqiZeKXqxyERtyQXZzW" ascii //weight: 2
        $x_2_5 = "DQ98T2gjmVMUvh3cGgaYiXm1Xv2R7mR6eD" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 3 of ($x_2_*))) or
            ((2 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ClipBanker_BMX_2147967442_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.BMX!MTB"
        threat_id = "2147967442"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Clipper - Background Clipboard Monitor" ascii //weight: 1
        $x_1_2 = "ClipperHidden" ascii //weight: 1
        $x_1_3 = "GetClipboardData" ascii //weight: 1
        $x_1_4 = "Start silent monitoring" ascii //weight: 1
        $x_1_5 = "Windows startup" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NB_2147968010_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NB!MTB"
        threat_id = "2147968010"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {ff c9 83 c9 fc ff c1 c1 e1 03 b8 05 81 5c 12 d3 e8 41 30 00 ff c2 49 ff c0 83 fa 2b 7c d8 48 8d 45 80 48 c7 c3 ff ff ff ff 48 ff c3 80 3c 18 00 75 f7}  //weight: 2, accuracy: High
        $x_1_2 = {d3 e8 41 30 00 ff c2 49 ff c0 83 fa 2b 7c d8 e9 9e 09 00 00 83 f8 02}  //weight: 1, accuracy: High
        $x_1_3 = "CryptoClipper" ascii //weight: 1
        $x_1_4 = "neute" ascii //weight: 1
        $x_1_5 = "GetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NP_2147968011_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NP!MTB"
        threat_id = "2147968011"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 ff c9 4a 8d 04 8b 42 8b 14 10 49 03 d2 41 b8 c5 9d 1c 81 0f b6 02 48 ff c2 84 c0 74 23 66 90 0f be c0 41 33 c0 44 69 c0 93 01 00 01}  //weight: 2, accuracy: High
        $x_1_2 = {41 81 f8 b9 ea b1 41 74 0a 45 85 c9 75 ba 48 8b 09 eb 85 8b 4f 1c 49 03 ca 8b 47 24}  //weight: 1, accuracy: High
        $x_1_3 = "(https:\\/\\/.*) (\\d{1})" ascii //weight: 1
        $x_1_4 = "Apache Friends" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SXB_2147968807_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SXB!MTB"
        threat_id = "2147968807"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 83 fe 0f 48 0f 47 55 d7 4c 8d 43 01 48 8b c8 e8 ?? ?? ?? ?? 48 8b cf ff 15 ?? ?? ?? ?? 41 8b de 0f 1f 40 00 33 c9 ff 15 ?? ?? ?? ?? 85 c0 75 17 b9 0a 00 00 00 ff 15 ?? ?? ?? ?? ff c3 83 fb 05 7c e2}  //weight: 30, accuracy: Low
        $x_20_2 = {4c 8d 84 24 70 02 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 40 ff 15 ?? ?? ?? ?? 83 f8 ff 0f 84 f5 00 00 00 45 33 c0 48 8d 54 24 40 48 8d 8c 24 80 04 00 00 ff 15 ?? ?? ?? ?? 85 c0 0f 84 d7 00 00 00 48 8d 4c 24 40 ff 15 ?? ?? ?? ?? 83 f8 ff 74 10 83 c8 06 48 8d 4c 24 40 8b d0 ff 15}  //weight: 20, accuracy: Low
        $x_10_3 = "ReflectiveLoader" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_DK_2147971658_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.DK!MTB"
        threat_id = "2147971658"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Clipboard listener active" ascii //weight: 1
        $x_1_2 = "Replaced Bech32" ascii //weight: 1
        $x_1_3 = "ClipWatcher" ascii //weight: 1
        $x_1_4 = "Kill marker" ascii //weight: 1
        $x_1_5 = "self-destructing" ascii //weight: 1
        $x_1_6 = "Installing to hidden folder..." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SNJ_2147971982_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SNJ!MTB"
        threat_id = "2147971982"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {89 c2 31 c0 0f 1f 80 00 00 00 00 66 66 2e 0f 1f 84 00 00 00 00 00 66 66 2e 0f 1f 84 00 00 00 00 00 45 0f b6 0c 02 41 31 d1 44 88 0c 01 48 83 c0 01 49 39 c0 75 eb}  //weight: 2, accuracy: High
        $x_4_2 = {0f b6 44 1d 00 88 04 1e 48 83 c3 01 48 39 df 75 ef 31 c0 48 8d 0d ?? ?? ?? ?? 48 89 c2 83 e2 1f 0f b6 14 11 32 14 06 83 f2 f9 88 14 06 48 83 c0 01 48 39 d8 72 e4}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_MKA_2147972351_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.MKA!MTB"
        threat_id = "2147972351"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 8d 0c 06 48 83 f9 40 72 30 b1 40 28 c1 44 0f b6 f1 4c 8d 7f 18 48 8d 0c 07 48 83 c1 18 48 89 da 4d 89 f0}  //weight: 15, accuracy: High
        $x_10_2 = "Win32_ComputerSystemProduct" ascii //weight: 10
        $x_5_3 = "Win32_DiskDrive" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NCD_2147972489_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NCD!MTB"
        threat_id = "2147972489"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "11e42a38-602b-4be0-b5ec-a8beff66ab97" ascii //weight: 10
        $x_10_2 = "bitcoincash:" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SXC_2147972504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SXC!MTB"
        threat_id = "2147972504"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_40_1 = {ba 01 00 00 00 33 c9 ff 15 ?? ?? ?? ?? 48 89 44 24 20 48 83 7c 24 20 00 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 3d b7 00 00 00 75 0d 48 8b 4c 24 20 ff 15}  //weight: 40, accuracy: Low
        $x_10_2 = "update-S-1-5-21-14297136-4737252683-281" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AAA_2147973528_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AAA!AMTB"
        threat_id = "2147973528"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "D:\\PROJECTVS\\clipper\\clipper\\x64\\Release\\clipper.pdb" ascii //weight: 15
        $x_2_2 = "ETH/BNB" ascii //weight: 2
        $x_2_3 = "api.telegram.org" ascii //weight: 2
        $x_2_4 = "/sendMessage" ascii //weight: 2
        $x_2_5 = "Global\\CLRHostMutex" ascii //weight: 2
        $x_2_6 = "??1_Lockit@std@@QEAA@XZ" ascii //weight: 2
        $x_2_7 = "GetClipboardData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SNQ_2147973581_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SNQ!MTB"
        threat_id = "2147973581"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {81 f3 b9 79 37 9e c1 c3 0d 44 69 c1 65 89 07 6c 41 03 d8 44 8b c1 48 8b 16 42 0f b6 14 02 8b c3 c1 e8 10 0f b6 c0 33 d0 43 88 14 06 ff c1 3b cf 7c ce}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_B_2147973835_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.B!AMTB"
        threat_id = "2147973835"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "svchost_task.exeAdd-MpPreference" ascii //weight: 3
        $x_3_2 = "main.getReplacementAddress" ascii //weight: 3
        $x_3_3 = "main.(*WindowsClipboard).processClipboardChange" ascii //weight: 3
        $x_3_4 = "main.(*C2Client).sendTelegramMessage" ascii //weight: 3
        $x_2_5 = "main.listenForAdminCommands" ascii //weight: 2
        $x_2_6 = "main.addToDefenderExclusions" ascii //weight: 2
        $x_2_7 = "main.detectClipAddress" ascii //weight: 2
        $x_1_8 = "fatal error: bcryptprimitives.dll not found" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AMX_2147975332_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AMX!MTB"
        threat_id = "2147975332"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Global\\CryptoClipboardMonitor_SingleInstance" wide //weight: 10
        $x_5_2 = "ClipboardMonitorClass" wide //weight: 5
        $x_5_3 = "GetClipboardData" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_GVF_2147976075_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.GVF!MTB"
        threat_id = "2147976075"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 f6 55 40 88 34 11 48 ff c2 48 39 d3 7e 08 0f b6 34 10 77 eb}  //weight: 1, accuracy: High
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = "Start-Process '%s' -Verb RunAs" ascii //weight: 1
        $x_1_4 = "Startupfloat32float64" ascii //weight: 1
        $x_1_5 = "-ExecutionPolicy" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NZB_2147976141_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NZB!MTB"
        threat_id = "2147976141"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "asynctimerchanCloseClipboardEmptyClipboardRegSetValueExW" ascii //weight: 1
        $x_2_2 = "h48lPFYpsTvQJZF4EKyI4aLHaev3CxivZmv7yZig9pc=" ascii //weight: 2
        $x_1_3 = "EH0zSVneZPSuFR11BlR9YppQTVDbh5+16AmcJi4g1z4=" ascii //weight: 1
        $x_1_4 = "ldflags=\"-H windowsgui -s -w" ascii //weight: 1
        $x_1_5 = "atotto/clipboard.readAll" ascii //weight: 1
        $x_1_6 = "Go build ID:" ascii //weight: 1
        $x_1_7 = "HanLaoMroNkoVaiaesadxshaavxfmanetcgodnstcpudpgcmTEMP.exe.lnktruereadopensyncpipefileStat.com.bat.cmd" ascii //weight: 1
        $x_2_8 = "C:/Users/kylan/go/pkg/mod/github.com/atotto/clipboard@v0.1.4/clipboard_windows.go" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_NZD_2147976241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.NZD!MTB"
        threat_id = "2147976241"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "h48lPFYpsTvQJZF4EKyI4aLHaev3CxivZmv7yZig9pc=" ascii //weight: 2
        $x_1_2 = "EH0zSVneZPSuFR11BlR9YppQTVDbh5+16AmcJi4g1z4=" ascii //weight: 1
        $x_1_3 = "ldflags=\"-H windowsgui -s -w" ascii //weight: 1
        $x_1_4 = "atotto/clipboard.readAll" ascii //weight: 1
        $x_1_5 = "Go build ID:" ascii //weight: 1
        $x_1_6 = "(*CBCDecrypter).CryptBlocks" ascii //weight: 1
        $x_1_7 = "_expand_key_256b" ascii //weight: 1
        $x_2_8 = "C:/Users/kylan/go/pkg/mod/github.com/atotto/clipboard@v0.1.4/clipboard_windows.go" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_KKA_2147976249_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.KKA!MTB"
        threat_id = "2147976249"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "main.detectClipAddress" ascii //weight: 7
        $x_6_2 = "main.getReplacementAddress" ascii //weight: 6
        $x_5_3 = "main.getClipAddresses" ascii //weight: 5
        $x_4_4 = "main.(*WindowsClipboard).processClipboardChange" ascii //weight: 4
        $x_3_5 = "main.(*C2Client).SendClipNotification" ascii //weight: 3
        $x_2_6 = "main.(*C2Client).sendTelegramMessage" ascii //weight: 2
        $x_1_7 = "main.addToDefenderExclusions" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AB_2147977039_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AB!MTB"
        threat_id = "2147977039"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 8b c3 83 e0 1f 44 0f b6 8c 30 ?? ?? ?? ?? 44 32 8c 33 ?? ?? ?? ?? 48 3b ca 73 21 48 8d 41 01 48 83 fa 10 48 89 44 24 30 48 8d 44 24 20 49 0f 43 c0 44 88 0c 08}  //weight: 4, accuracy: Low
        $x_1_2 = "Global\\msv78runid-syncx59401" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_AB_2147977039_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.AB!MTB"
        threat_id = "2147977039"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b c7 83 e0 1f 46 0f b6 0c 30 44 32 0c 2f 48 8b 4b 10 48 8b 53 18 48 3b ca 73 1f 48 8d 41 01 48 89 43 10 48 8b c3 48 83 fa}  //weight: 5, accuracy: High
        $x_3_2 = "Global\\msv78runid-syncx59401" ascii //weight: 3
        $x_2_3 = "bitcoincash" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SY_2147977045_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SY!MTB"
        threat_id = "2147977045"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {4c 8d 35 9a d0 fe ff 4d 8b e1 49 8b e8 4c 8b ea 4b 8b 8c fe 00 c7 02 00 4c 8b 15 2a 51 01 00 48 83 cf ff 41 8b c2 49 8b d2 48 33 d1 83 e0 3f 8a c8 48 d3 ca 48 3b d7 0f 84 5b 01 00 00}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_CN_2147978370_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.CN!MTB"
        threat_id = "2147978370"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ReflectiveLoader" ascii //weight: 1
        $x_1_2 = "CloseClipboard" ascii //weight: 1
        $x_1_3 = "GetClipboardSequenceNumber" ascii //weight: 1
        $x_1_4 = "SetClipboardData" ascii //weight: 1
        $x_1_5 = "GetClipboardData" ascii //weight: 1
        $x_1_6 = "RegSetValueExA" ascii //weight: 1
        $x_2_7 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
        $x_1_8 = "Global\\msv78runid-syncx59401" ascii //weight: 1
        $x_1_9 = "bitcoincash:" ascii //weight: 1
        $x_1_10 = "Set-Cookie" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_SG_2147979630_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.SG!MTB"
        threat_id = "2147979630"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {4b 8b 8c fe d0 86 03 00 4c 8b 15 ea e6 02 00 48 83 cf ff 41 8b c2 49 8b d2 48 33 d1 83 e0 3f 8a c8 48 d3 ca 48 3b d7 0f 84 5b 01 00 00}  //weight: 6, accuracy: High
        $x_1_2 = "Global\\{B7E4D9C1-6A2F-4E8B-9C3D-1F5A7E2B8D94}" ascii //weight: 1
        $x_1_3 = "syshost.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_PAHZ_2147983785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.PAHZ!MTB"
        threat_id = "2147983785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 c2 03 d6 6b c8 07 43 32 8c 38 b8 d8 04 00 41 32 ce 42 88 4c 05 c0 4c 03 c6 83 fa 0d 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ClipBanker_TI_2147985018_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ClipBanker.TI!MTB"
        threat_id = "2147985018"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ClipBanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "bitcoincash:" ascii //weight: 2
        $x_1_2 = "addr1" ascii //weight: 1
        $x_1_3 = "GetClipboardData" ascii //weight: 1
        $x_1_4 = "ClipMonWnd" ascii //weight: 1
        $x_1_5 = "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer" ascii //weight: 1
        $x_1_6 = "\\init.dat" ascii //weight: 1
        $x_1_7 = "MicrosoftEdgeUpdateTaskMachineCore" ascii //weight: 1
        $x_1_8 = "schtasks.exe /Create /TN \"" ascii //weight: 1
        $x_2_9 = "\\\"\" /SC ONLOGON /IT /RL HIGHEST /F /DELAY 0001:00" ascii //weight: 2
        $x_1_10 = "Global\\Microsoft.Windows.Search.Instance" ascii //weight: 1
        $x_1_11 = "g%LOCALAPPDATA%\\Temp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

