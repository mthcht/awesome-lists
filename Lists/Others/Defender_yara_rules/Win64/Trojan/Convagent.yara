rule Trojan_Win64_Convagent_AD_2147782130_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AD!MTB"
        threat_id = "2147782130"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 89 5c 24 08 48 89 74 24 10 48 89 7c 24 18 4c 89 64 24 20 55 41 56 41 57 48 8d ac 24 d0 fe ff ff 48 81 ec 30 02 00 00 48 8b 05 51 5f 00 00 48 33 c4 48 89 85 20 01 00 00 bf 46 9c 00 00 c7 85 f0 00 00 00 18 00 21 00 8b df c7 85 f4 00 00 00 70 00 0d 00 c7 85 f8 00 00 00 bb 00 ab 00 c7 44 24 30 b3}  //weight: 10, accuracy: High
        $x_3_2 = "OpenDodgem" ascii //weight: 3
        $x_3_3 = "NotifyBullock64" ascii //weight: 3
        $x_3_4 = "GetThreadPriorityBoost" ascii //weight: 3
        $x_3_5 = "WorkInhalator" ascii //weight: 3
        $x_3_6 = "Ayer" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_BO_2147829152_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.BO!MTB"
        threat_id = "2147829152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "144.172.83.13/Agent64.bin" ascii //weight: 5
        $x_5_2 = "rookbolin.net/Agent64.bin" ascii //weight: 5
        $x_5_3 = "38.108.119.121/Agent64.bin" ascii //weight: 5
        $x_1_4 = "ConvertBmp" ascii //weight: 1
        $x_1_5 = "ConvertJpg" ascii //weight: 1
        $x_1_6 = "ConvertTiff" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 3 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Convagent_SPS_2147847222_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SPS!MTB"
        threat_id = "2147847222"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/q /c sc.exe sdset msdtc \"D:(A;;DCLCWPDTSDCC;;;IU)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)\" & sc stop msdtc & takeown /F C:\\ProgramData\\oci.txt" ascii //weight: 1
        $x_1_2 = "/q /c REG ADD HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\MSDTC\\MTxOCI /v \"OracleOciLib\" /t REG_SZ /d \"../../ProgramData/oci.txt\" /f" ascii //weight: 1
        $x_1_3 = "cmd /c schtasks /create /sc HOURLY /TN \"MicroSoft\\Windows\\AppID\\KeepMsdtc\" /TR \"cmd /c sc config msdtc start= auto && sc start msdtc\" /ru system /f" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_CRHW_2147847765_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.CRHW!MTB"
        threat_id = "2147847765"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b9 04 00 00 00 41 b8 00 10 00 00 8b d6 48 8b cb ff 15 ?? ?? ?? ?? 48 85 c0 74 20 4c 8d 4d 04 41 b8 04 01 00 00 8b d6 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 74 ?? b8 01 00 00 00 eb}  //weight: 1, accuracy: Low
        $x_1_2 = {68 74 74 70 3a 2f 2f 34 35 2e 32 30 34 2e 37 31 2e 31 33 33 2f [0-31] 2e 65 78 65}  //weight: 1, accuracy: Low
        $x_1_3 = {68 74 74 70 3a 2f 2f 34 35 2e 32 30 34 2e 37 31 2e 31 33 33 2f [0-31] 2e 64 6c 6c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_CRHY_2147847776_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.CRHY!MTB"
        threat_id = "2147847776"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "422db991-42b2-4702-b6fb-c5c3fb94c169" ascii //weight: 1
        $x_1_2 = "7e4190ab-a183-f7de-bd5a-12273c88116f" ascii //weight: 1
        $x_1_3 = "1dda6a36-4ad3-5683-6c05-f6b970d1c5d1" ascii //weight: 1
        $x_1_4 = "9a5f21be-5e99-00a3-ea64-09442b7333de" ascii //weight: 1
        $x_1_5 = "dc3f152e-6ea0-cfb4-352c-4f79df6c0f35" ascii //weight: 1
        $x_1_6 = "5ace7675-2f0c-b5de-1ce7-bd7a1fcd3e15" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_RF_2147890028_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.RF!MTB"
        threat_id = "2147890028"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Go build ID: \"v1kga1LUcgRyO0Zvvzn0/9iKKAfyHByOKTWGgdQIL/QKhnXcChtCeC0Pn3m5s0/VObPL1hkuIcjIcSzUbdS" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MB_2147892756_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MB!MTB"
        threat_id = "2147892756"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 d2 48 8b 44 24 28 b9 20 00 00 00 48 f7 f1 48 8b c2 48 8b 0d ?? ?? ?? ?? 0f b6 04 01 48 8d 0d ?? ?? ?? ?? 48 8b 54 24 28 0f b6 0c 11 33 c8 8b c1 48 8b 4c 24 28 48 8b 54 24 48 48 03 d1 48 8b ca 88 01 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_DS_2147895071_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.DS!MTB"
        threat_id = "2147895071"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 89 7c 24 28 44 89 7c 24 20 45 33 c9 4d 8b c6 33 d2 33 c9 ff 15 [0-4] 48 8b d8 48 85 c0 0f 84 [0-4] ba ff ff ff ff 48 8b c8 ff 15 [0-4] 48 8b cb ff 15}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 7d c8 48 2b df 48 c1 fb 03 41 b9 40 00 00 00 41 b8 00 10 00 00 48 8b d3 33 c9 ff 15 [0-4] 4c 8b f0 48 85 c0 0f 84}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NG_2147895471_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NG!MTB"
        threat_id = "2147895471"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 84 7d 01 00 00 8b 16 48 8b 00 48 c7 04 d0 ?? ?? ?? ?? e9 f9 fe ff ff 45 31 c0 ba ?? ?? ?? ?? 48 8d 0d 87 f4 09 00 e8 6f 22 00 00 81 38 ?? ?? ?? ?? 48 89 05 da 7c 0c}  //weight: 5, accuracy: Low
        $x_1_2 = "powershell -ep bypass -w hidden -e" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_CP_2147899924_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.CP!MTB"
        threat_id = "2147899924"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 89 f0 49 29 c0 48 89 c1 ba ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 85 c0 74 ?? 8b 08 31 f9 8b 50 ?? 44 31 f2 09 ca 74 ?? 48 ff c0 eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NC_2147900476_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NC!MTB"
        threat_id = "2147900476"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {40 32 ff 40 88 7c 24 ?? e8 6f ec ff ff 8a d8 8b 0d f3 d4 02 00 83 f9 ?? 0f 84 1d 01 00 00 85 c9 75 4a}  //weight: 5, accuracy: Low
        $x_1_2 = "A2ma6Aw" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NC_2147900476_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NC!MTB"
        threat_id = "2147900476"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f 57 c0 0f 11 44 24 08 0f 11 44 24 18 48 8d 0d ce 99 02 00 48 89 4c 24 08 48 89 44 24 10 48 8b 44 24 30 48 89 44 24 18 48 8d 44 24 38 48 89 44 24 20 48 8d 44 24 08 48 89 04 24 e8 a2 fa 02 00 31 c0}  //weight: 2, accuracy: High
        $x_1_2 = {48 8d 05 90 d4 3d 00 48 89 04 24 e8 c7 78 fd ff 48 8b 84 24 80 00 00 00 84 00 8b 8c 24 88 00 00 00 48 63 c9 48 81 f9 00 00 00 40 0f 87 25 02 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_RC_2147902105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.RC!MTB"
        threat_id = "2147902105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 88 db 80 f3 ff 80 e3 01 40 b6 01 40 88 f7 40 80 f7 01 45 88 de 41 20 fe 44 08 f3 40 88 f7}  //weight: 5, accuracy: High
        $x_1_2 = {6f 75 74 2e 64 6c 6c 00 78 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SPGE_2147902438_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SPGE!MTB"
        threat_id = "2147902438"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8b c9 33 c9 8b d1 8b c1 4d 8b c1 66 41 83 38 5c 0f 44 c2 66 41 39 08 74 08 ff c2 49 83 c0 02}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NA_2147910672_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NA!MTB"
        threat_id = "2147910672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 6d 00 31 c0 31 c9 31 d2 48 c7 c3 ff ff ff ff 31 f6 31 ff 45 31 c0 eb ?? 4d 8d 48 01 48 ff c2 4c 39 c9 49 0f 4c c9 41 89 d9 4c 89 c3}  //weight: 1, accuracy: Low
        $x_1_2 = {4c 8b 8c dc ?? ?? 00 00 4c 8b 94 dc ?? ?? 00 00 4d 0f af d1 4c 89 94 dc ?? ?? 00 00 48 ff c0 31 db}  //weight: 1, accuracy: Low
        $x_1_3 = {48 c7 84 dc ?? ?? 00 00 00 00 00 00 49 89 d2 49 89 c3 49 8d 43 01 4c 89 d2 31 db}  //weight: 1, accuracy: Low
        $x_2_4 = "JMPZ @listensocket" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Convagent_RZ_2147914030_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.RZ!MTB"
        threat_id = "2147914030"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 c7 48 8b 75 10 48 c7 c1 ?? ?? ?? 00 48 c1 e9 03 f3 48 a5 48 8d 45 e8 48 83 ec 20 48 c7 c1 ?? ?? ?? 00 48 8b 55 10 4c 8b 45 10 49 89 c1}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_CCJB_2147915025_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.CCJB!MTB"
        threat_id = "2147915025"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 3b 66 10 76 ?? 55 48 89 e5 48 83 ec 30 48 8d 05 ?? ?? ?? ?? bb ?? 01 00 00 e8 ?? ?? ?? ?? 90 48 85 c9 74 ?? 31 c0 31 db 48 89 d9 48 83 c4 30 5d c3 48 8d 0d ?? ?? ?? ?? bf 01 00 00 00 31 f6 49 c7 c0 ff ff ff ff e8 ?? ?? ?? ?? 48 83 c4 30 5d}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARA_2147915122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARA!MTB"
        threat_id = "2147915122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\AntiReverseTest\\" ascii //weight: 2
        $x_2_2 = "-WindowStyle Hidden -PassThru" ascii //weight: 2
        $x_2_3 = "start /b PowerShell.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_TPAA_2147918098_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.TPAA!MTB"
        threat_id = "2147918098"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {ff c2 48 63 ca 0f b6 04 19 88 04 1f 44 88 0c 19 0f b6 0c 1f 49 03 c9 0f b6 c1 0f b6 04 18 41 30 02 49 ff c2 49 8b c2 49 2b c6 49 3b c3 72 a3}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ASJ_2147920617_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ASJ!MTB"
        threat_id = "2147920617"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 54 24 08 03 14 24 33 54 24 04 89 54 24 ?? 8b 54 24 1c e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AL_2147924844_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AL!MTB"
        threat_id = "2147924844"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Sources\\Add\\vermut\\x64\\Release\\vermut.pdb" ascii //weight: 5
        $x_2_2 = "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"Add-MpPreference -ExclusionPath" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_GZN_2147926485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.GZN!MTB"
        threat_id = "2147926485"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {41 8b f6 33 d2 b9 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8b d8 48 83 f8 ?? ?? ?? c7 45 ?? 38 02 00 00 48 8d 55 ?? 48 8b c8 ff 15}  //weight: 4, accuracy: Low
        $x_2_2 = {48 8b cb ff 15 ?? ?? ?? ?? 85 c0 75}  //weight: 2, accuracy: Low
        $x_1_3 = "data\\zcrxdebug.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NAC_2147926643_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NAC!MTB"
        threat_id = "2147926643"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "/C sc create XblGame binPath=\"C:\\Users\\Public\\data\\mdwslp.exe\" start= auto" ascii //weight: 2
        $x_1_2 = "/C sc start XblGame" ascii //weight: 1
        $x_1_3 = "C:\\Users\\Public\\data\\zcrxdebug.txt" ascii //weight: 1
        $x_1_4 = "C:\\Windows\\System32\\signtool.exe" ascii //weight: 1
        $x_1_5 = "C:\\Users\\Public\\data\\mdwslp.exe" ascii //weight: 1
        $x_1_6 = {44 00 3a 00 5c 00 77 00 6f 00 72 00 6b 00 5c 00 5f 00 5f 00 63 00 68 00 72 00 6f 00 6d 00 65 00 5f 00 65 00 78 00 5f 00 69 00 6e 00 73 00 74 00 61 00 6c 00 6c 00 5c 00 5f 00 5f 00 6d 00 79 00 5f 00 73 00 72 00 63 00 5c 00 73 00 72 00 63 00 5c 00 5f 00 52 00 65 00 6c 00 65 00 61 00 73 00 65 00 5c 00 [0-31] 2e 00 70 00 64 00 62 00}  //weight: 1, accuracy: Low
        $x_1_7 = {44 3a 5c 77 6f 72 6b 5c 5f 5f 63 68 72 6f 6d 65 5f 65 78 5f 69 6e 73 74 61 6c 6c 5c 5f 5f 6d 79 5f 73 72 63 5c 73 72 63 5c 5f 52 65 6c 65 61 73 65 5c [0-31] 2e 70 64 62}  //weight: 1, accuracy: Low
        $x_1_8 = "powershell -Command \"New-SelfSignedCertificate -Type CodeSigning -Subject 'CN=aaa' -KeyUsage DigitalSignature" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 6 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Convagent_AMCW_2147929517_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AMCW!MTB"
        threat_id = "2147929517"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 6e 74 69 63 68 65 61 74 00 42 69 72 64 00 43 61 74 00 43 72 61 62 00 44 6f 67 00 44 75 63 6b 00 45 6c 65 70 68 61 6e 74 00 48 6f 70 65 00 4b 6e 69 67 68 74 00 4d 6f 6c 64 6f 76 61 00 4f 6d 61 72 00 50 65 6e 67 75 69 6e 00 57 6f 6c 66 00 44 6c 6c 43 61 6e 55 6e 6c 6f 61 64 4e 6f 77 00 44 6c 6c 47 65 74 43 6c 61 73 73 4f 62 6a 65 63 74 00 44 6c 6c 4d 61 69 6e 00 44 6c 6c 52 65 67 69 73 74 65 72 53 65 72 76 65 72 00 44 6c 6c 55 6e 72 65 67 69 73 74 65 72 53 65 72 76 65 72}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_PMM_2147932482_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.PMM"
        threat_id = "2147932482"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {88 85 4f 03 00 00 0f b6 85 4f 03 00 00 83 f0 01 84 c0 74 0a bb 01 00 00 00 e9}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_CCJT_2147933440_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.CCJT!MTB"
        threat_id = "2147933440"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 c2 41 2a c0 f6 d0 41 fe c0 48 ff c1 30 41 ff 44 3a c2 72}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARAZ_2147937060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARAZ!MTB"
        threat_id = "2147937060"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {30 14 18 0f b6 ca 6b d1 07 02 d0 48 ff c0 48 3d}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARAZ_2147937060_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARAZ!MTB"
        threat_id = "2147937060"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 2b c8 0f b6 04 0f 43 30 04 10 49 ff c0 4d 3b c1 72}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARAZ_2147937060_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARAZ!MTB"
        threat_id = "2147937060"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "smessageFromHell.txt" ascii //weight: 2
        $x_2_2 = "Nojan" ascii //weight: 2
        $x_2_3 = "NEVER open files from strangers" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_A_2147939483_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.A!MTB"
        threat_id = "2147939483"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 8b ad d8 03 00 00 49 83 ef 01 73 f3 6a 01 58 48 89 85 c0 01 00 00 45 31 ff 45 31 c0 eb 29}  //weight: 1, accuracy: High
        $x_1_2 = "Convert]::FromBase64String(" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_A_2147939483_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.A!MTB"
        threat_id = "2147939483"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 c1 e2 20 89 c0 b9 01 00 00 00 41 bb 6b 00 00 00 48 89 d6 48 bb 1b 94 73 d5 41 db 27 51 49 ba 41 e5 c6 d8 79 2b 3f ae 49 b8 cf 2d b8 f1 36 5a 7e 9c 48 09 c6}  //weight: 20, accuracy: High
        $x_15_2 = {48 bb d5 ab 0e 2a a0 d4 5e 80 b9 01 00 00 00 49 ba 41 e5 c6 d8 79 2b 3f ae 49 b8 cf 2d b8 f1 36 5a 7e 9c}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_A_2147939483_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.A!MTB"
        threat_id = "2147939483"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 c7 84 24 70 0f 00 00 d9 1d 00 00 48 c7 84 24 78 0f 00 00 1e 18 00 00 48 c7 84 24 80 0f 00 00 a0 20 00 00 48 c7 84 24 88 0f 00 00 1e 18 00 00}  //weight: 30, accuracy: High
        $x_20_2 = {48 c7 84 24 00 0f 00 00 ef 01 00 00 48 c7 84 24 08 0f 00 00 1e 18 00 00 48 c7 84 24 10 0f 00 00 30 06 00 00 48 c7 84 24 18 0f 00 00 a0 20 00 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_GTM_2147939771_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.GTM!MTB"
        threat_id = "2147939771"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {64 65 2e 0d ?? ?? ?? ?? 00 00 00 00 00 00 27 33 c6 ce 63 52 ?? 9d 63 52 ?? 9d 63 52 ?? 9d 6a 2a 3b 9d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NL_2147944294_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NL!MTB"
        threat_id = "2147944294"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 83 ec 60 48 8d 6c 24 ?? 48 89 4d f0 48 89 55 f8 48 8d 45 f0 48 89 45 c0 48 c7 45 c8 01 00 00 00 48 c7 45 d0 08 00 00 00 0f 57 c0 0f 11 45 d8 4c 8d 05 28 34 11 00 48 8d 4d c0 31 d2 e8 0d ff ff ff}  //weight: 2, accuracy: Low
        $x_1_2 = {8b 45 f8 48 8b 50 08 48 85 d2 74 0d 4c 8b 40 10 48 8b 4d e8 e8 79 4c ad ff ba ?? 00 00 00 41 b8 ?? 00 00 00 48 8b 4d e0 e8 65 4c ad ff 31 c0 48 83 c4 48 5e 5d}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_NR_2147945688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.NR!MTB"
        threat_id = "2147945688"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 c7 85 b8 00 00 00 1f 00 00 00 0f 10 05 a3 bf 02 00 0f 11 00 f2 0f 10 05 a8 bf 02 00 f2 0f 11 40 10 0f b7 0d a4 bf 02 00 66 89 48 18 0f b6 0d 9b bf 02 00 88 48 1a c6 40 1b 00 80 3d 33 2c 04 00 00 0f 84 93 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = "WriteProcessMemory of DLL path to remote address" ascii //weight: 1
        $x_1_3 = "DLL injected" ascii //weight: 1
        $x_1_4 = "DLL decryption tasks to complete" ascii //weight: 1
        $x_1_5 = "chrome_inject.exe" wide //weight: 1
        $x_1_6 = "chrome_decrypt.dll" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARAX_2147945733_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARAX!MTB"
        threat_id = "2147945733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {f7 e9 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 36 0f b6 c1 2a c2 04 38 41 30 00 ff c1 4d 8d 40 01 83 f9 0f 7c d4}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARAX_2147945733_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARAX!MTB"
        threat_id = "2147945733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "schtasks /delete /tn \"WindowsUpdate\" /f >nul 2>&1" ascii //weight: 2
        $x_2_2 = "-DisableRealtimeMonitoring" ascii //weight: 2
        $x_2_3 = "-DisableScriptScanning" ascii //weight: 2
        $x_2_4 = "-DisablePrivacyMode" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MX_2147947636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MX!MTB"
        threat_id = "2147947636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 78 10 48 c7 40 18 0f 00 00 00 40 88 38 48 8d 54 24 40 66 48 0f 7e c1 66 0f 6f c1 66 0f 73 d8 08 66 48 0f 7e c0 48 83 f8 0f 48 0f 47 d1 66 49 0f 7e c8 48 8d 8d 50 01}  //weight: 1, accuracy: High
        $x_1_2 = "discord.com/api/webhooks" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MX_2147947636_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MX!MTB"
        threat_id = "2147947636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {78 1e 45 33 c0 48 8d 95 c0 03 00 00 48 8d 4d a0 ff 15 3d 23 00 00 48 8d 4d a0 ff 15 1b 23 00 00 0f 57 c0}  //weight: 1, accuracy: High
        $x_1_2 = "C:\\Users\\1337\\Source\\Repos\\spread\\x64\\Release\\loader.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_GVB_2147949246_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.GVB!MTB"
        threat_id = "2147949246"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "://194.26.192.94:7777/blacklist" ascii //weight: 2
        $x_1_2 = ".exehijacked" ascii //weight: 1
        $x_1_3 = "chacha20" ascii //weight: 1
        $x_1_4 = "File saved to: " ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AHB_2147949262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHB!MTB"
        threat_id = "2147949262"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 44 0f d6 bc 24 10 01 00 00 c6 44 24 37 00 44 0f 11 bc 24 e0 00 00 00 44 0f 11 bc 24 f0 00 00 00 44 0f 11 bc 24 00 01 00 00 48 c7 84 24 e8 00 00 00 ?? 00 00 00 48 8d 15}  //weight: 20, accuracy: Low
        $x_10_2 = {48 89 44 24 78 48 89 5c 24 60 48 89 4c 24 68 44 0f 11 7c 24 38 44 0f 11 7c 24 48 48 8d 44 24 38 bb ?? 00 00 00 48 89 d9 e8}  //weight: 10, accuracy: Low
        $x_5_3 = "yEvDbFtSaxX58PKud1_R/S-QOuT3xil3h78nB5S3F/kzV00x19StYII30di6uc/mhCUpRZcuBqK_lOWxmQ_" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AHC_2147951083_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHC!MTB"
        threat_id = "2147951083"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 c7 84 24 70 01 00 00 2e 00 00 00 48 c7 84 24 78 01 00 00 64 00 00 00 48 c7 84 24 80 01 00 00 6c 00 00 00 48 c7 84 24 88 01 00 00 6c 00 00 00 48 8d 05}  //weight: 20, accuracy: High
        $x_10_2 = {48 c7 84 24 18 03 00 00 63 00 00 00 48 c7 84 24 20 03 00 00 65 00 00 00 48 c7 84 24 28 03 00 00 73 00 00 00 48 c7 84 24 30 03 00 00 41 00 00 00 48 8d 05}  //weight: 10, accuracy: High
        $x_5_3 = "main.getObfuscatedShellcode" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_GVC_2147951846_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.GVC!MTB"
        threat_id = "2147951846"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {42 8d 04 29 3b 43 08 73 28 8b d0 4c 8b 03 41 3b c7 73 1e 41 0f b6 04 16 44 8b d1 46 0f b6 54 16 10 41 33 c2 41 88 04 10 ff c1 41 3b cc 7c d1}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MK_2147953620_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MK!MTB"
        threat_id = "2147953620"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {49 89 f0 49 89 f9 41 ff d7 48 89 87 98 0a 00 00 49 ff c6 48 63 ?? ?? ?? ?? ?? 48 81 c7 a0 0a 00 00 49 39 c6}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MK_2147953620_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MK!MTB"
        threat_id = "2147953620"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {4c 63 c1 48 8d 05 0f e8 ff ff 48 89 44 24 30 c6 44 24 20 00 48 8d 15 1e 41 03 00 48 8d 4c 24 30}  //weight: 15, accuracy: High
        $x_10_2 = {48 89 4c 24 30 48 8d 0d 12 49 03 00 48 89 4c 24 20 48 8d 15 26 49 03 00 4c 8d 4c 24 30 41 b8 04 00 00 00 48 89 c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MK_2147953620_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MK!MTB"
        threat_id = "2147953620"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {0f b6 43 40 83 63 44 fe 83 e0 f0 83 c8 05 88 43 40 f0 83 05 c9 bb 0b 00 01 48 8b 4b 30 48 85 c9}  //weight: 15, accuracy: High
        $x_10_2 = {4c 8b 05 f9 13 0a 00 41 89 fa 4c 89 cd 41 c1 fa 05 4d 63 d2 4d 8b 18 41 89 f8 41 83 e0 1f 49 c1 e0 06 4f 03 04 d3 41 80 78 08}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MKA_2147957518_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MKA!MTB"
        threat_id = "2147957518"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {41 bc 01 00 00 00 4c 89 e1 48 8b 95 98 05 00 00 48 8b 9d b8 05 00 00 49 89 d8 e8 ?? ?? ?? ?? 48 89 9d 00 05 00 00 4c 89 a5 80 05 00 00 4c 89 a5 08 05 00 00 48 89 9d 10 05 00 00 48 89 f1 48 8b 95 68 05}  //weight: 15, accuracy: Low
        $x_10_2 = {4c 01 fb 48 89 9d e0 04 00 00 0f 10 85 00 05 00 00 0f 29 85 d0 04 00 00 48 8b 95 d0 03 00 00 48 8d 04 55}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SX_2147957568_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SX!MTB"
        threat_id = "2147957568"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "31"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c6 84 24 c8 01 00 00 53 c6 84 24 c9 01 00 00 68 c6 84 24 ca 01 00 00 65 c6 84 24 cb 01 00 00 6c c6 84 24 cc 01 00 00 6c c6 84 24 cd 01 00 00 45 c6 84 24 ce 01 00 00 78 c6 84 24 cf 01 00 00 65 c6 84 24 d0 01 00 00 63 c6 84 24 d1 01 00 00 75 c6 84 24 d2 01 00 00 74 c6 84 24 d3 01 00 00 65 c6 84 24 d4 01 00 00 45 c6 84 24 d5 01 00 00 78 c6 84 24 d6 01 00 00 41}  //weight: 20, accuracy: High
        $x_10_2 = {48 03 c8 48 8b c1 48 89 44 24 60 48 8b 94 24 88 00 00 00 48 8b 4c 24 60 ff 15 ?? ?? ?? ?? 85 c0 75 37 8b 44 24 58 48 8b 4c 24 48}  //weight: 10, accuracy: Low
        $x_1_3 = "ActionQueue.DLL.MUI" ascii //weight: 1
        $x_1_4 = "cdprt.dll.mui" ascii //weight: 1
        $x_1_5 = "localsec.dll.mui" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Convagent_KK_2147957569_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 0f b6 1c 7b 8d 6b bf 44 8d 73 20 40 80 fd 1a 41 0f b6 ee 0f 43 eb 69 de ?? ?? ?? ?? 40 0f b6 f5 31 de 48 ff c7 eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 83 c0 02 66 83 fa 5c 0f b7 10 4c 0f 44 e0 66 85 d2 75 ec}  //weight: 20, accuracy: High
        $x_10_2 = {81 bc 24 30 04 00 00 57 32 43 01}  //weight: 10, accuracy: High
        $x_5_3 = "nexs.my" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8d 14 00 83 e2 1f 41 0f b6 14 11 30 10 48 83 c0 01 48 39 c8}  //weight: 20, accuracy: High
        $x_10_2 = {48 89 c1 83 e1 03 0f b6 8c 0c 98 00 00 00 30 0c 02 48 83 c0 01 48 39 c7}  //weight: 10, accuracy: High
        $x_5_3 = "moz_cookies" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 ff c4 45 8d 4d bf 45 89 eb 41 80 cb 20 41 80 f9 1a 45 0f b6 cd 45 0f b6 db 45 0f 43 d9 45 0f b6 cb 44 31 cd 69 ed 93 01 00 01}  //weight: 20, accuracy: High
        $x_10_2 = "wincfg.exe" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 63 44 24 20 48 8b 4c 24 40 0f b6 04 01 89 44 24 28 8b 44 24 20 99 f7 7c 24 24 8b c2 48 98 48 8b 4c 24 50 0f b6 04 01 8b 4c 24 28 33 c8 8b c1 48 63 4c 24 20 48 8b 54 24 48 88 04 0a 8b 44 24 20 ff c0 89 44 24 20}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 83 c2 03 48 6b c0 ?? 48 01 ?? 48 83 c0 02 ?? 8d 14 ?? 42 8a 04 10 ?? 32 04 ?? 42 8a 14 12 ?? 32 54 ?? 01 49 83 ?? 02 0f b6 c0 0f b6 d2 c1 e2 08 09 c2 66 42 89 94 1d 1a 22 00 00 49 83 c3 02 83 c1 02 41 83 c0 02 49 83 c1 02}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 44 24 44 8b 4c 24 40 03 c8 8b c1 0f b6 4c 24 44 8b 54 24 40 23 d1 8b ca d1 e1 2b c1 8b 4c 24 40 88 84 0c b0 02 00 00 eb}  //weight: 20, accuracy: High
        $x_10_2 = {8b 44 24 40 48 8b 8c 24 88 00 00 00 0f b6 04 01 8b 4c 24 40 48 8b 94 24 88 00 00 00 0f b6 84 04 b0 02 00 00 88 04 0a eb}  //weight: 10, accuracy: High
        $x_5_3 = "1d.bin" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8d 50 01 49 83 c3 01 44 0f b6 c2 0f b6 d2 0f b6 04 14 42 8d 0c 08 44 0f b6 c9 0f b6 c9 44 0f b6 14 0c 44 88 14 14 88 04 0c 02 04 14 0f b6 c0 0f b6 04 04 41 30 43 ff 49 39 db}  //weight: 20, accuracy: High
        $x_10_2 = {89 c8 45 0f b6 04 01 41 83 f0 ?? 44 88 04 0a 48 83 c1 01 48 83 f9}  //weight: 10, accuracy: Low
        $x_5_3 = "wz_cfg.ini" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 51 04 44 8b 51 38 48 83 c1 04 89 d3 41 89 d1 c1 ea 03 c1 cb 07 41 c1 c1 0e 41 31 d9 44 89 d3 44 31 ca 44 8b 49 20 44 03 49 fc c1 c3 0f 44 01 ca 45 89 d1 41 c1 ea 0a 41 c1 c1 0d 41 31 d9 45 31 d1 44 01 ca 89 51 3c 48 3b 4c 24 38}  //weight: 20, accuracy: High
        $x_10_2 = "58efc16570945fde8369c72760bbfd74" wide //weight: 10
        $x_5_3 = "/push_file/%d" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "InitializeNtFunctions: gAVEvasion.Initialize..." ascii //weight: 4
        $x_3_2 = "InitializeNtFunctions: gAVEvasion OK" ascii //weight: 3
        $x_2_3 = "[psspoof] FAILED nt=0x%08X explorer=%lu psPath=%s" ascii //weight: 2
        $x_1_4 = "AV evasion initialization failed" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KK_2147957569_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KK!MTB"
        threat_id = "2147957569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f be 14 08 66 89 54 45 d0 48 83 c0 01 48 83 f8 05}  //weight: 20, accuracy: High
        $x_10_2 = {0f b7 07 35 49 8b 00 00 0f b6 4f 02 81 f1 c8 00 00 00 66 09 c1}  //weight: 10, accuracy: High
        $x_5_3 = "Memory changed to PAGE_EXECUTE_READ" ascii //weight: 5
        $x_3_4 = "Searching for syscall" ascii //weight: 3
        $x_2_5 = "Failed to find 'mov rcx, r8' pattern" ascii //weight: 2
        $x_1_6 = "Resolved BaseThreadInitXFGThunk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARR_2147957637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARR!MTB"
        threat_id = "2147957637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 c9 42 0f b6 14 0c 42 8d 0c 12 44 0f b6 d1 42 0f b6 0c 14 42 88 0c 0c 42 88 14 14 42 0f b6 0c 0c 03 d1 0f b6 ca 0f b6 14 0c 30 14 28 ff c0 3b c3}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARR_2147957637_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARR!MTB"
        threat_id = "2147957637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {f7 e7 c1 ea ?? 0f b7 c2 6b c8 ?? 0f b7 c7 41 03 fc 66 2b c1 66 83 c0 ?? 66 31 06 48 8d 76 02}  //weight: 15, accuracy: Low
        $x_5_2 = {44 33 c1 41 69 c8 ?? ?? ?? ?? 44 0f b7 00 48 8d 40 ?? 45 85 c0 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARR_2147957637_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARR!MTB"
        threat_id = "2147957637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = "$gDwPLbFmVXwalYfhjhCm@KMTrdxTPV@F@Cxb@@cSkY@gIZKaITdD@A@Y@" ascii //weight: 6
        $x_4_2 = "x/Ulx/9nx/9n*" ascii //weight: 4
        $x_8_3 = "$EwILqBRMgMZYVFstauuE@PPtKQY@QLL@@buMONpnxJQs@X@" ascii //weight: 8
        $x_2_4 = {48 63 d0 8b 14 91 48 63 c8 83 f2 ?? 89 c1 81 c1}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_ARR_2147957637_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.ARR!MTB"
        threat_id = "2147957637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_13_1 = {44 33 f8 41 8b c1 c1 e8 ?? 44 33 f8 41 8d 04 12}  //weight: 13, accuracy: Low
        $x_10_2 = {8b c7 c1 c8 ?? 44 03 e1 45 03 63 c8 33 d0 45 03 63 ec 8b c7 c1 e8}  //weight: 10, accuracy: Low
        $x_5_3 = "ClientPackets.PasswordPacketpassword" ascii //weight: 5
        $x_2_4 = "C:\\Users\\decel\\vcpkg\\buildtrees\\abseil\\src\\20250127.1-a0a219bf72.clean\\absl\\synchronization\\mutex.cc" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SXA_2147957889_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SXA!MTB"
        threat_id = "2147957889"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "^-([^: ]+)[ :]?([^:]*)$" ascii //weight: 3
        $x_3_2 = "payload" ascii //weight: 3
        $x_2_3 = "$decodedFile.hex" ascii //weight: 2
        $x_2_4 = "(\"cmd.exe\", \"powershell.exe\", \"reg.exe\", \"schtasks.exe\", \"sc.exe\")" ascii //weight: 2
        $x_1_5 = "Extensions = @(\".scr\", \".pif\", \".com\", \".bat\", \".cmd\", \".vbs\", \".vbe\", \".js\", \".jse\", \".wsf\", \".wsh\", \".ps1\", \".dll\")" ascii //weight: 1
        $x_1_6 = "$process.Kill()" ascii //weight: 1
        $x_1_7 = "Copy-Item $systemPath $tempPath -ErrorAction SilentlyContinue" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_LMA_2147959066_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.LMA!MTB"
        threat_id = "2147959066"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 c7 44 24 58 00 00 00 00 48 83 fa 0d 72 ?? 48 ba 55 61 39 65 6e 61 62 6c 48 33 10 49 b8 61 62 6c 65 5f 69 66 49 4c 33 40 05 49 09 d0 0f}  //weight: 20, accuracy: Low
        $x_10_2 = {48 8b 44 24 48 48 8b 8e d0 02 00 00 48 8b 96 d8 02 00 00 48 29 ca 48 c1 fa 03 48 39 d0 0f 83 77 01 00 00 4c 8b 86 98 02 00 00 4c 3b 86 a0 02 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SXD_2147961199_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SXD!MTB"
        threat_id = "2147961199"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 83 fc 10 74 39 41 b8 10 00 00 00 4c 89 e1 48 89 ea 49 89 f9 e8 ?? ?? ?? ?? 48 83 fa 03 0f 86 ?? ?? ?? ?? 8b 00 49 83 fc 0c 89 c1 0f c9 0f 45 c8 42 89 8c 24 ?? ?? ?? ?? 49 83 c4 04 eb c1}  //weight: 20, accuracy: Low
        $x_10_2 = {48 29 c4 48 89 ce 4c 8d 8c 24 78 01 00 00 41 c7 01 30 75 00 00 c7 44 24 20 04 00 00 00 ba ff ff 00 00 41 b8 06 10 00 00 ff 15 ?? ?? ?? ?? 83 f8 ff 74 04 31 c9 eb 10 ff 15 ?? ?? ?? ?? 89 c1 48 c1 e1 20 48 83 c9 02}  //weight: 10, accuracy: Low
        $x_5_3 = {49 89 d1 48 8d 94 24 a0 07 00 00 b9 80 00 00 00 31 c0 48 89 d7 f3 ab 4c 8d 84 24 00 03 00 00 41 c7 00 00 01 00 00 b9 01 00 00 00 41 ff d1 85 c0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SXF_2147962947_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SXF!MTB"
        threat_id = "2147962947"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 b8 8a ba 71 12 b4 83 d2 dc 48 89 44 24 ?? 48 8b 44 24 ?? 48 89 44 24 ?? 48 b8 61 91 2c 5b a5 ce 58 d0 48 89 44 24 ?? 48 8b 44 24 ?? 48 89 44 24 ?? 49 b8 cf c2 18 66 e4 f1 bd bf}  //weight: 30, accuracy: Low
        $x_10_2 = {33 db 48 8b 03 48 8b cb ff 10 48 8b 03 ba 01 00 00 00 48 8b cb ff 50 08 b9 10 00 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MKC_2147963111_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MKC!MTB"
        threat_id = "2147963111"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {45 8b fe 41 8b f6 45 8b ee 41 83 fc 03 41 b8 ff 7f 00 00 0f 94 c0 41 d1 ef c1 ee 02 33 d2 41 c1 ee 03 41 83 e7 01 83 e6 01 89 44 24 74 41 83 e6 01 41 83 e5 01}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SXG_2147964946_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SXG!MTB"
        threat_id = "2147964946"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {f3 0f 6f 8c 08 ?? ?? ?? ?? f3 0f 6f 84 05 ?? ?? ?? ?? 0f 57 c8 f3 0f 7f 8c 05 ?? ?? ?? ?? 48 83 c0 10 48 83 f8 20 7c d8}  //weight: 20, accuracy: Low
        $x_10_2 = {48 89 45 00 48 8b 45 00 48 89 45 ?? 48 8b 84 11 ?? ?? ?? ?? 48 31 44 0d ?? 48 83 c1 08 48 83 f9 10}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_VGX_2147967508_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.VGX!MTB"
        threat_id = "2147967508"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 c2 42 32 84 31 ?? ?? ?? ?? 88 04 0b 02 d1 80 e2 7f 48 ff c1 48 83 f9 3d 72 e4}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_SXH_2147967726_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.SXH!MTB"
        threat_id = "2147967726"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {83 e0 0f c1 e9 04 0f b7 04 47 66 89 44 24 ?? 8b c1 83 e0 0f c1 e9 04 0f b7 04 47 66 89 44 24 ?? 8b c1 83 e0 0f c1 e9 04}  //weight: 30, accuracy: Low
        $x_10_2 = {66 41 89 08 48 8d 52 ?? 0f b7 4c 55 ?? 4d 8d 40 ?? 41 ff c2 66 85 c9 75 e7}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AHA_2147968043_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHA!MTB"
        threat_id = "2147968043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 09 c0 44 0f b6 42 ff 41 c1 e0 ?? 44 09 c0 89 84 0c b8 00 00 00 48 83 c1 ?? 48 83 f9 ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {88 4a fc 88 6a fd c1 ee ?? c1 e9 ?? 40 88 72 fe 88 4a ff 49 83 f9 ?? 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_CPI_2147969308_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.CPI!MTB"
        threat_id = "2147969308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "myprofessionalconvert.com" ascii //weight: 1
        $x_1_2 = "appsetuppdf.com" ascii //weight: 1
        $x_1_3 = "conv.doceditorinc.com" ascii //weight: 1
        $x_1_4 = "tools.documentmanagementsetup.com" ascii //weight: 1
        $x_1_5 = "tool.securedocumentinstaller.com" ascii //weight: 1
        $x_10_6 = "Are you sure you want to quit" ascii //weight: 10
        $x_10_7 = "Do you want to reboot now?" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Convagent_AHD_2147970290_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHD!MTB"
        threat_id = "2147970290"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 0f fc c8 66 0f ?? ?? ?? ?? ?? ?? 66 0f ef d0 66 0f ?? ?? ?? ?? ?? ?? 66 0f ?? ?? ?? ?? ?? ?? 66 0f ?? ?? ?? ?? ?? ?? 66 0f db cb}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 c0 66 0f 6e c0 66 0f 60 c0 f2 0f 70 c0 ?? 66 0f 6f c8 66 0f fc ce 66 0f ?? ?? ?? ?? ?? ?? 66 0f}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AHE_2147970409_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHE!MTB"
        threat_id = "2147970409"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "screen_startscreen_stopwebcam_startwebcam_stopsrc\\services\\media.rs" ascii //weight: 30
        $x_20_2 = "userpass[ENCRYPTED]commandsrc\\handlers\\command.rs" ascii //weight: 20
        $x_10_3 = "spqWindowsUpdateManagersvchost.exeInvoice_Update.pdfsrc\\handlers\\interaction.rs" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AHF_2147971170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHF!MTB"
        threat_id = "2147971170"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "main.(*Client).connectWithRetry" ascii //weight: 30
        $x_20_2 = "main.(*Client).screenshotLoop" ascii //weight: 20
        $x_10_3 = "main.(*Client).handleExecuteCommand" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AHF_2147971170_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHF!MTB"
        threat_id = "2147971170"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Browser profiles loop completed." ascii //weight: 30
        $x_20_2 = "Parsing Chromium cookies..." ascii //weight: 20
        $x_10_3 = "Exception during installed apps collection." ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_LR_2147972499_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.LR!MTB"
        threat_id = "2147972499"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 8b ca 8b c6 41 f7 e2 c1 ea 04 0f b7 c2 6b c8 32 41 0f b7 c2 66 2b c1 66 41 03 c4 66 42 31 84 4d ac 01 00 00 45 03 d7 41 83 fa 05}  //weight: 20, accuracy: High
        $x_10_2 = {45 03 d7 48 8d 40 02 66 44 39 30 75 ?? 45 03 d7 41 8b da 4c 8d 5d 58 4d 0f 44 de}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Convagent_AHG_2147974544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AHG!MTB"
        threat_id = "2147974544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8d 44 24 68 4c 89 7c 24 30 4c 89 64 24 38 4c 8d 4c 24 60 f3 0f 6f 44 24 30 48 89 6c 24 40 33 d2 4c 89 74 24 48 41 b8 ?? ?? ?? ?? 0f 57 44 24 40 33 c9 66 0f 7f 44 24 50}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_MKD_2147974772_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.MKD!MTB"
        threat_id = "2147974772"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f af d0 89 d3 83 f3 fe b9 e1 ca a0 3a b8 59 98 24 27 bf e1 ca a0 3a}  //weight: 20, accuracy: High
        $x_15_2 = {0f af d0 89 d3 83 f3 fe b9 45 ef 9d 78 b8 59 98 24 27 bf 45 ef 9d 78}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_B_2147976969_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.B!MTB"
        threat_id = "2147976969"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "Add-MpPreference -ExclusionProcess 'explorer.exe','Thunder.exe','RuntimeBroker.exe'\"" wide //weight: 15
        $x_10_2 = "[SUCCESS] Defender exclusion added silently." wide //weight: 10
        $x_5_3 = "[INFO] Executing hidden command..." wide //weight: 5
        $x_3_4 = "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"" wide //weight: 3
        $x_2_5 = "[ERROR] PowerShell timed out after 15s." wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_B_2147976969_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.B!MTB"
        threat_id = "2147976969"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f be c2 6b c8 25 80 c1 27 32 8c 17 ?? ?? ?? ?? 88 4c 14 50 48 ff c2 48 83 fa 0f}  //weight: 20, accuracy: Low
        $x_10_2 = {bb 02 00 00 00 48 89 b4 24 48 05 00 00 8b d3 48 89 bc 24 50 05 00 00 ff 54 24 78 8b f0 8b f8 c1 ee 1f 40 84 f6}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_B_2147976969_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.B!MTB"
        threat_id = "2147976969"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "abe shim: loaded without OSCRYPT_INLINE*" ascii //weight: 40
        $x_30_2 = "abe shim: abe_decrypt_cli rc=3 hint_edge=%d" ascii //weight: 30
        $x_20_3 = "abe host: DecryptData hr=%08X err=%lu" ascii //weight: 20
        $x_10_4 = "abe shim: Edge decrypt failed rc=%lu" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AH_2147977179_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AH!MTB"
        threat_id = "2147977179"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Interesting clipboard content detected (crypto, cards, keys, passwords, login URLs)" ascii //weight: 30
        $x_20_2 = "Clipboard address swapping active" ascii //weight: 20
        $x_10_3 = "[POSSIBLE PASSWORD INPUT --" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AZ_2147977201_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AZ!MTB"
        threat_id = "2147977201"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {02 c8 32 ca 0f b6 f9 43 0f b6 54 41 ?? 41 0f b6 c0 6b c8 ?? 0f b6 44 24 30 02 c8 32 ca 0f b6 c1 66 c1 e0 ?? 66 0b c7 66 42 89 84 44 ?? ?? ?? ?? 49 ff c0 49 83 f8}  //weight: 11, accuracy: Low
        $x_9_2 = {33 d2 48 8b c1 49 f7 f4 42 0f b6 04 2a 30 04 0b 48 ff c1 48 3b ce 72}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AZ_2147977201_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AZ!MTB"
        threat_id = "2147977201"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "VANISH AUTH LOG:" ascii //weight: 30
        $x_20_2 = "{\"text\": \"Strive Vanish Edition\"}}]}" ascii //weight: 20
        $x_10_3 = "); if ($output -is [array]) { $output -join ', ' } else { $output.Trim() }" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_A_2147977914_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.A"
        threat_id = "2147977914"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "34"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 8b 0e 49 8b 56 08 e8 ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 4c 8d b4 24 ?? ?? ?? ?? 41 b8 0a 00 00 00 4c 89 f1 e8 ?? ?? ?? ?? 4c 8b 7b 08 48 8b 43 10 48 8d 0d}  //weight: 10, accuracy: Low
        $x_10_2 = {48 89 83 78 01 00 00 48 8b 84 24 ?? ?? ?? ?? 48 89 83 80 01 00 00 48 8d 05 ?? ?? ?? ?? 48 89 83 98 01 00 00 48 c7 83 a0 01 00 00 0b 00 00 00 4c 89 a3 b0 01 00 00 c6 83 ba 01 00 00 00 4c 8d bb 68 01 00 00}  //weight: 10, accuracy: Low
        $x_10_3 = {48 8b 4c 24 ?? 0f 11 43 19 48 89 43 28 48 89 4b 30 48 8d 05 ?? ?? ?? ?? 48 89 43 48 48 c7 43 50 0c 00 00 00 4c 89 7b 60 c6 43 6a 00 4c 8d 73 18}  //weight: 10, accuracy: Low
        $x_1_4 = "auth_verifiedexecute_commandfile_actiontask_actionutility_actioninteract_actionnotification_actionsettings_actionclipboard_actionadvanced_actionstream_actionaudio_action" ascii //weight: 1
        $x_1_5 = "dump_browserescalatebrowser" ascii //weight: 1
        $x_1_6 = "screen_startscreen_stopwebcam_startwebcam_stop" ascii //weight: 1
        $x_1_7 = "powershell-NoProfile-NonInteractive-CommandtitleSystem Message" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_C_2147977990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.C!MTB"
        threat_id = "2147977990"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {49 8b 00 8b 08 ba 56 41 4c 49 31 d1 0f b6 40 04 83 f0 44 09 c8 74}  //weight: 30, accuracy: High
        $x_20_2 = "c2_agent" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_C_2147977990_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.C!MTB"
        threat_id = "2147977990"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[agent] copy watchdog spawn failed:" ascii //weight: 10
        $x_5_2 = "[agent] copy schedule expired, exiting copy instance" ascii //weight: 5
        $x_3_3 = "[agent] copy stop requested, exiting copy instance" ascii //weight: 3
        $x_2_4 = "[agent] heartbeat timeout, reconnecting" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_BA_2147978007_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.BA!MTB"
        threat_id = "2147978007"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 01 88 06 88 11 0f b6 06 8b 4d ?? 02 c2 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 0f 47 3b 7d fc 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_VX_2147980285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.VX!MTB"
        threat_id = "2147980285"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.sendInventory" ascii //weight: 1
        $x_1_2 = "main.polyFingerprint" ascii //weight: 1
        $x_1_3 = "BrowserProfiles" ascii //weight: 1
        $x_1_4 = "sysinfo.HostInfo" ascii //weight: 1
        $x_1_5 = "sysinfo.vmwareBackdoorRaw" ascii //weight: 1
        $x_1_6 = "sysinfo.windowsProcessArtifacts" ascii //weight: 1
        $x_1_7 = "sysinfo.windowsDeviceArtifacts" ascii //weight: 1
        $x_1_8 = "sysinfo.windowsServiceArtifacts" ascii //weight: 1
        $x_1_9 = "sysinfo.probeVMwarePortIsolated" ascii //weight: 1
        $x_1_10 = "client/sysinfo.windowsRegistryArtifacts" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_KKA_2147980316_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.KKA!MTB"
        threat_id = "2147980316"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 84 24 90 00 00 00 48 8b 00 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 ba ?? ?? ?? ?? ?? ?? ?? ?? 48 31 d1 48 31 c8 48 ba ?? ?? ?? ?? ?? ?? ?? ?? 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 31 ca 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 49 b8 ?? ?? ?? ?? ?? ?? ?? ?? 4c 31 c1 48 31 ca}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AR_2147980992_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AR!MTB"
        threat_id = "2147980992"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 0f b6 c1 45 0f b6 04 30 45 30 04 0e 48 ff c1 48 39 c8 75}  //weight: 5, accuracy: High
        $x_5_2 = "p1=%s|o1=%d|hb=%d|fz=%s|lk=1" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AR_2147980992_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AR!MTB"
        threat_id = "2147980992"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {45 8b c1 41 0f b6 c1 41 ff c1 6b d0 0d 80 c2 ?? 43 32 14 02 42 88 94 04 ?? ?? ?? ?? 41 83 f9 20 72}  //weight: 11, accuracy: Low
        $x_9_2 = {41 0f b6 c9 0f b6 14 0c 42 32 14 38 42 88 14 30 48 ff c0 48 3b c3 72}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AR_2147980992_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AR!MTB"
        threat_id = "2147980992"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {41 32 0c 78 0f b6 d1 40 0f b6 c7 6b c8 ?? 8a 44 24 30 02 c8 41 32 4c 78 ?? 0f b6 c1 66 c1 e0 ?? 66 0b c2 66 89 84 7c ?? ?? ?? ?? 48 ff c7 48 83 ff}  //weight: 11, accuracy: Low
        $x_9_2 = {33 d2 48 8b c1 48 f7 74 24 40 8a 04 1a 30 04 0f 48 ff c1 48 3b ce 72}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AE_2147981150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AE!MTB"
        threat_id = "2147981150"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 98 48 8b 94 24 ?? ?? ?? ?? 48 01 d0 0f b6 00 83 f0 ?? 89 c2 8b 44 24 ?? 48 98 88 54 04}  //weight: 15, accuracy: Low
        $x_5_2 = {48 89 c1 48 8b 05 ?? ?? ?? ?? ff d0 8b 15 ?? ?? ?? ?? 8b 44 24 7c 31 d0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_GV_2147981435_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.GV!MTB"
        threat_id = "2147981435"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 2b c7 89 c1 48 d3 e2 89 d1 4c 8b f7 49 d3 ee 44 30 36 48 83 c6 01 4c 39 de 48 8d 15 ?? ?? ?? ?? 49 0f 45 d2 48 63 12 48 01 ea}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_AV_2147982142_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.AV!MTB"
        threat_id = "2147982142"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f b6 14 04 49 89 c0 41 83 e0 ?? 31 ca 42 32 94 04 ?? ?? ?? ?? 83 c1 ?? 41 88 14 04 48 83 c0 01 48 3d ?? ?? ?? ?? 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_BV_2147982910_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.BV!MTB"
        threat_id = "2147982910"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {47 0f b6 04 ?? 32 54 08 ?? 44 32 04 08 88 94 04}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_2147984789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent!atmn"
        threat_id = "2147984789"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "WebhookB64" ascii //weight: 3
        $x_3_2 = "KeylogCommand" ascii //weight: 3
        $x_2_3 = "ClipwatchCommand" ascii //weight: 2
        $x_2_4 = "TokenPattern" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Convagent_LA_2147985764_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Convagent.LA!MTB"
        threat_id = "2147985764"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[CLIPJACK]%d|%d" ascii //weight: 1
        $x_2_2 = "Reload module OOM" ascii //weight: 2
        $x_3_3 = "Kernel is busy..." ascii //weight: 3
        $x_4_4 = "PendingTask OOM" ascii //weight: 4
        $x_5_5 = "Run module %s failed with %d" ascii //weight: 5
        $x_6_6 = "deserialize_kernel_params failed" ascii //weight: 6
        $x_7_7 = "Load module crashed, exc=0x%08X" ascii //weight: 7
        $x_8_8 = "asd.hybdcyyys.shop" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

