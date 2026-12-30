rule Trojan_Win64_SalatStealer_PSC_2147956566_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.PSC!MTB"
        threat_id = "2147956566"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 47 67 41 64 41 42 30 41 48 41 41 63 77 41 36 41 43 38 41 4c 77 42 6e 41 47 6b 41 64 41 42 6f 41 48 55 41 59 67 41 75 41 47 4d 41 62 77 42 74 41 43 38 41 63 77 42 68 41 47 30 41 62 67 42 70 41 47 34 41 61 67 42 68 41 44 59 41 4e 67 41 32 41 43 38 [0-31] 41 48 49 41 59 51 42 33 41 43 38 41 63 67 42 6c 41 47 59 41 63 77 41 76 41 47 67 41 5a 51 42 68 41 47 51 41 63 77 41 76 41 47 30 41 59 51 42 70 41 47 34 41 4c 77}  //weight: 5, accuracy: Low
        $x_5_2 = "powershell -ExecutionPolicy Bypass -EncodedCommand %s" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_FG_2147959571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.FG!MTB"
        threat_id = "2147959571"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 35 78 60 ee 00 0f b6 14 16 31 ea 8b 6c 24 50 88 14 2b 8d 45 01 8d 15 78 48 ed 00 39 42 04}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_ABS_2147960464_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.ABS!MTB"
        threat_id = "2147960464"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {4d 01 d3 44 01 d1 44 01 d2 45 01 d0 49 ff c2 49 0f af fa 48 01 de 49 d3 c3 89 d1 48 d3 cf 44 89 c1 48 d3 c6 49 31 fb 48 31 f7 48 81 f6 ?? ?? ?? ?? 48 ff cb eb}  //weight: 6, accuracy: Low
        $x_1_2 = "svchostdwmaudiodgsearchindexer''Add-MpPreference -ExclusionPath '' -Force" ascii //weight: 1
        $x_1_3 = "searchindexer''Add-MpPreference -ExclusionPath '' -Force" ascii //weight: 1
        $x_1_4 = "APPDATAProgramDataMicrosoftWindowsSecurityC:\\ProgramDataC:\\Users\\Public" ascii //weight: 1
        $x_1_5 = "HDUILPGT\\\\Bxrgdhdui\\\\Lxcsdlh!Stutcstg\\\\Tmrajhxdch\\\\EpiwhAPPDATAProgramDataMicrosoftWindowsSecurityC:\\ProgramDataC:\\Users\\Public" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_SalatStealer_ASL_2147961689_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.ASL!MTB"
        threat_id = "2147961689"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 14 01 83 f2 55 88 14 08 48 ff c1 48 39 cb 7f ee 48 89 d9 48 89 c3 31 c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_SS_2147961906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.SS!MTB"
        threat_id = "2147961906"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 4c 24 50 c7 44 24 20 40 00 00 00 31 d2 4d 89 f0 41 b9 00 30 00 00 e8 a9 b3 01 00 48 85 c0 0f 84 40 01 00 00 49 89 c7 48 8d 84 24 10 01 00 00 48 83 20 00 41 b9 00 10 00 00 4c 39 ce 4c 0f 42 ce 48 8b 4c 24 50 48 89 44 24 20 4c 89 fa 49 89 f8 e8 75 b3 01 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_ASLT_2147963355_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.ASLT!MTB"
        threat_id = "2147963355"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {01 d0 0f b6 c0 89 85 b0 00 00 00 8b 85 bc 00 00 00 48 63 d0 48 8b 85 e0 00 00 00 48 01 d0 44 0f b6 00 8b 85 b0 00 00 00 48 98 0f b6 4c 05 a0 8b 85 bc 00 00 00 48 63 d0 48 8b 85 e0 00 00 00 48 01 d0 44 89 c2 31 ca 88 10}  //weight: 2, accuracy: High
        $x_1_2 = {48 89 42 38 48 8b 85 d0 03 00 00 4c 8b 40 28 48 8b 85 d0 03 00 00 48 8b 00 48 8d 15 ?? ?? ?? ?? 48 89 c1 41 ff d0 48 8b 95 d0 03 00 00 48 89 42 40 48 8b 85 d0 03 00 00 4c 8b 40 28 48 8b 85 d0 03 00 00 48 8b 00 48 8d 15 ?? ?? ?? ?? 48 89 c1 41 ff d0 48 8b 95 d0 03 00 00 48 89 42 48 48 8b 85 d0 03 00 00 4c 8b 40 28 48 8b 85 d0 03 00 00 48 8b 00 48 8d 15 ?? ?? ?? ?? 48 89 c1 41 ff d0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_ABST_2147965895_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.ABST!MTB"
        threat_id = "2147965895"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 ff c5 45 32 14 08 41 8d 40 01 44 8d 0c b5 ?? ?? ?? ?? ff c6 45 88 14 09 44 32 1c 08 41 8d 41 01 44 88 1c 08 41 8d 40 02 32 1c 08 41 8d 41 02 88 1c 08 41 8d 40 03 40 32 3c 08 41 8d 41 03 40 88 3c 08 83 fe}  //weight: 3, accuracy: Low
        $x_2_2 = "cmd.exe /c powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"Add-MpPreference -ExclusionPath '%s' -Force -ErrorAction SilentlyContinue" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_GXH_2147966520_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.GXH!MTB"
        threat_id = "2147966520"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {01 d0 0f b6 c0 29 d0 4c 63 d0 42 0f b6 54 14 ?? 89 d1 44 01 da 41 89 d0 41 c1 f8 ?? 41 c1 e8 ?? 44 01 c2 0f b6 d2 44 29 c2 41 89 d3 48 63 d2 44 0f b6 44 14 ?? 46 88 44 14 ?? 88 4c 14 ?? 42 02 4c 14 ?? 0f b6 c9 0f b6 54 0c ?? 30 13 48 83 c3 ?? 49 39 d9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_NMX_2147970421_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.NMX!MTB"
        threat_id = "2147970421"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "main.executeFile" ascii //weight: 5
        $x_5_2 = "main.getPassword" ascii //weight: 5
        $x_5_3 = "main.melt" ascii //weight: 5
        $x_5_4 = "main.decrypt" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_NMX_2147970421_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.NMX!MTB"
        threat_id = "2147970421"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "main.disableTamperProtection" ascii //weight: 5
        $x_5_2 = "main.stopDefenderService" ascii //weight: 5
        $x_5_3 = "main.disableDefenderViaReg" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_DGRS_2147971899_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.DGRS!MTB"
        threat_id = "2147971899"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b 4c 24 ?? 4c 8b c7 4d 2b c1 48 8b c2 4a 8d 0c 0a 83 e0 1f 48 ff c2 0f b6 44 30 ?? 41 32 04 08 88 01 48 3b d3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_IDK_2147974125_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.IDK!MTB"
        threat_id = "2147974125"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 0c 10 32 8d ?? ?? ?? ?? 88 8c 05 ?? ?? ?? ?? 48 8d 48 ?? 80 7c 10 ?? ?? 74 ?? 48 83 f8 ?? 48 89 c8 72 ?? eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_Z_2147975816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.Z!MTB"
        threat_id = "2147975816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.getGeckoCookies" ascii //weight: 1
        $x_1_2 = "main.getChromeAutofils" ascii //weight: 1
        $x_1_3 = "main.runKeylogger" ascii //weight: 1
        $x_1_4 = "salat/task.go" ascii //weight: 1
        $x_1_5 = "salat/screenshot.CaptureRect" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_DRX_2147976352_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.DRX!MTB"
        threat_id = "2147976352"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {69 f6 6d 4e c6 41 48 8b c3 81 c6 39 30 00 00 8b ce 48 c1 e9 10 48 f7 e1 48 c1 ea 05 48 8d 04 d2 48 c1 e0 02 48 2b c8 0f b6 44 0c 78 43 88 04 03 49 ff c0 4d 3b c2}  //weight: 2, accuracy: High
        $x_2_2 = {48 8d 44 24 60 48 2b c1 48 ff c9 48 89 4d f0 0f b6 00 41 32 04 3e 88 07 48 ff c7 48 83 ee 01}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AS_2147976940_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AS!MTB"
        threat_id = "2147976940"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b 02 48 8b 52 08 44 0f 11 bc 24 98 00 00 00 44 0f 11 bc 24 a8 00 00 00 44 0f 11 bc 24 b8 00 00 00 48 c7 84 24 a0 00 00 00 ?? ?? ?? ?? 4c 8d 0d bc 3f 10 00 4c 89 8c 24 98 00 00 00 48 c7 84}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AH_2147977180_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AH!MTB"
        threat_id = "2147977180"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "main.extractGeckoPasswords" ascii //weight: 30
        $x_20_2 = "main.setFileHiddenSystem" ascii //weight: 20
        $x_10_3 = "main.hardcodedBrowserPaths" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AB_2147978391_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AB!MTB"
        threat_id = "2147978391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 14 01 30 14 07 48 ff c0 48 39 c6 77}  //weight: 5, accuracy: High
        $x_5_2 = {48 89 c1 44 89 da 83 e1 ?? 48 c1 e1 ?? d3 ea 44 89 c1 45 01 c8 44 31 d2 83 f1 1b 01 ca 32 14 38 88 14 03 48 ff c0 48 83 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AG_2147978650_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AG!MTB"
        threat_id = "2147978650"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 d0 41 0f af c3 83 e8 ?? 41 32 44 10 ?? 83 f0 5a 0f b6 c0 66 89 44 51 ?? 49 39 d1 75}  //weight: 5, accuracy: Low
        $x_5_2 = {48 89 c8 49 01 c9 45 89 d0 31 d2 83 e0 ?? 45 31 d8 45 32 01 41 01 ea 44 32 84 04 ?? ?? ?? ?? 48 89 c8 48 ff c1 48 f7 f7 44 32 44 14 ?? 45 88 01 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_PAID_2147979908_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.PAID!MTB"
        threat_id = "2147979908"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {30 14 0e 48 ff c1 eb ?? 31 c9 48 39 ?? 74 ?? 89 ca 83 e2 1f 8a 14 02 [0-1] 30 14 0e 48 ff c1 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_EX_2147980475_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.EX!MTB"
        threat_id = "2147980475"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8d 50 fe 83 e2 07 0f b6 14 0a 30 54 03 fe 8d 50 ff 83 e2 07 0f b6 14 0a 30 54 03 ff 89 c2 83 e2 07 0f b6 14 0a 30 14 03 48 83 c0 03 48 3d}  //weight: 2, accuracy: High
        $x_2_2 = {48 8d 04 52 4c 89 d2 48 29 c2 42 0f b6 44 02 ff 43 32 44 18 ff 42 0f b6 14 02 42 88 44 03 ff 43 32 14 18 42 88 14 03}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AW_2147982051_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AW!MTB"
        threat_id = "2147982051"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f b6 01 49 8b c9 48 2b cb 83 e1 ?? 0f b6 54 0c ?? 32 94 05 ?? ?? ?? ?? 41 8b c0 c1 e8 ?? 32 d0 41 8b c0 c1 e8 ?? 32 d0 41 0f b6 c0 69 c8 ?? ?? ?? ?? 41 ff c0 32 d1 41 88 11 49 ff c1 45 3b c2 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AT_2147982527_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AT!MTB"
        threat_id = "2147982527"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 c8 45 8d 4b ?? 44 6b c1 ?? 8d 48 ?? 83 e1 ?? 41 0f b6 14 0c 41 80 c0 ?? 41 2a d0 42 30 14 0e 8b 4c 24 ?? 83 c0 04 83 c1 08 41 3b cd 0f 86 ac fe ff ff}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AK_2147982693_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AK!MTB"
        threat_id = "2147982693"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {49 39 c0 74 ?? 48 0f af cb 48 01 f1 4c 39 c8 72 ?? 49 89 ca 49 c1 ea 12 49 31 ca 4d 89 d3 49 c1 eb 1b 45 31 da 44 88 14 02 48 ff c0 eb d2}  //weight: 6, accuracy: Low
        $x_4_2 = {48 39 d8 74 ?? 41 8a 14 04 30 14 06 48 ff c0 eb}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AU_2147982883_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AU!MTB"
        threat_id = "2147982883"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f b6 c2 45 8d 42 f8 6b d0 7d 41 8b c0 83 e0 1f 41 0f b6 0c 04 80 ea e8 2a ca 42 30 0c 07 41 83 c2 f8 41 83 fa 08 0f}  //weight: 30, accuracy: High
        $x_30_2 = {0f b6 c8 81 c2 6f f2 00 00 89 54 24 38 6b d1 7d 41 8b c9 83 e1 1f 46 0f b6 04 29 44 2a c2 41 80 e8 7d 46 30 04 0f 83 c0 02 41 8d 4f 04 41 3b cc 0f 86}  //weight: 30, accuracy: High
        $x_30_3 = {0f b6 c8 45 8d 4b ?? 44 6b c1 ?? 8d 48 ?? 83 e1 ?? 41 0f b6 14 0c 41 80 c0 ?? 41 2a d0 42 30 14 0e 8b 4c 24 ?? 83 c0 04 83 c1 08 41 3b cd 0f 86 ac fe ff ff}  //weight: 30, accuracy: Low
        $x_30_4 = {0f b6 c8 44 6b c1 7d 8d 48 03 83 e1 1f 81 c2 f7 dc 00 00 89 54 24 40 42 0f b6 14 29 41 80 c0 77 41 2a d0 43 30 14 0f 8b 4c 24 48 83 c0 04 83 c1 08 41 3b cc 0f}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_SalatStealer_LMX_2147982922_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.LMX!MTB"
        threat_id = "2147982922"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 c7 81 c0 03 00 00 02 00 00 00 48 8d 54 24 20 48 89 91 c8 03 00 00 48 8b 44 24 18 45 0f 57 ff 4c 8b 35 b6 33 1e 00 65 4d 8b 36}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AR_2147983567_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AR!MTB"
        threat_id = "2147983567"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b cb 4c 8d 8c 24 b0 00 00 00 41 b8 04 00 00 00 48 8b d5 ff 15}  //weight: 5, accuracy: High
        $x_10_2 = {41 0f b6 ca 44 6b c1 ?? 48 8b c8 83 e1 1f 81 c2 ?? ?? ?? ?? 89 54 24 28 0f b6 14 0f 41 80 e8 ?? 41 2a d0 43 30 14 0b 44 8b d0 85 c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_A_2147984116_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.A!MTB"
        threat_id = "2147984116"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {41 0f be c0 6b c8 ?? 42 32 8c 06 ?? ?? ?? ?? 41 32 cd 42 88 4c 05 48 41 ff c0 41 83 f8}  //weight: 15, accuracy: Low
        $x_10_2 = {48 8d 0c 1a 41 8a 04 0f 32 44 14 30 48 ff c2 41 88 04 0e 49 3b d0 72}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AE_2147984354_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AE!MTB"
        threat_id = "2147984354"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f b6 14 0f 41 2a d0 43 30 14 0b ff c0 41 3b c2 72}  //weight: 15, accuracy: High
        $x_10_2 = {41 8b c1 83 e0 1f 41 0f b6 0c 04 80 ea ?? 2a ca 41 30 0c 29 85 db 74}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_B_2147984765_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.B!MTB"
        threat_id = "2147984765"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 8d 0c 18 69 d1 ?? ?? 00 00 0f b6 c8 44 6b c1 ?? 8b c8 83 e1 ?? 81 c2 ?? ?? 00 00 89 54 24 40 41 0f b6 14 0c 41 2a d0 43 30 14 0f ff c0 41 3b c5 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AZ_2147985470_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AZ!MTB"
        threat_id = "2147985470"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0d 66 19 00 41 8d ?? 01 05 5f f3 6e 3c c1 e8 18 42 30 04 ?? 41 69 ?? a9 5c 38 17 45 69 ?? 95 0a 49 af 05 32 29 50 47 c1 e8 18 41 81 ?? e9 f6 cc d1 30 04 0b 41 8d ?? 02 41 8b ?? 41 83 ?? 03 c1 e8 18 30 04 0b 41 81}  //weight: 5, accuracy: Low
        $x_1_2 = "TCGTCGTCG" ascii //weight: 1
        $x_1_3 = "VMwareVMware" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_PS_2147985479_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.PS!MTB"
        threat_id = "2147985479"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {0f b6 c8 44 8d 0c 28 44 6b c1 7d 8b c8 83 e1 1f 0f b6 14 0e 41 2a d0 43 30 14 0a 44 8d 48 01 41 81 f9 00 00 02 00 73}  //weight: 4, accuracy: High
        $x_6_2 = {69 d1 4a 12 00 00 41 83 e1 1f 0f b6 c8 44 03 c0 81 c2 bb 84 00 00 89 54 24 18 6b d1 7d 42 0f b6 0c 0e 2a ca 80 e9 7d 43 30 0c 02 83 c0 02 8d 4b 04 41 3b cb 0f 86}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SalatStealer_AY_2147985526_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SalatStealer.AY!MTB"
        threat_id = "2147985526"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b c2 c1 e8 10 43 32 84 03 ?? ?? ?? ?? 42 88 44 05 e0 41 ff c0 45 3b c1 72}  //weight: 10, accuracy: Low
        $x_5_2 = {b9 32 00 00 00 ff 15 ?? ?? ?? ?? 48 8d 4c 24 30 ff 15 ?? ?? ?? ?? 48 39 5c 24 30 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

