rule Trojan_Win32_Tedy_A_2147830665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.A!MTB"
        threat_id = "2147830665"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {c7 45 e0 a1 0a 7c 7d c7 45 e4 37 fd 03 e6 c7 45 e8 9f 0e 3b 76}  //weight: 6, accuracy: High
        $x_4_2 = {8a 4c 05 e0 88 8c 30 04 07 00 00 83 c0 01 83 d2 00 75 05 83 f8 0f 72 e8}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MA_2147834060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MA!MTB"
        threat_id = "2147834060"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 45 f0 83 c0 01 89 45 f0 83 7d f0 03 7d 1a 8b 4d c4 03 4d e0 8b 55 f0 8a 44 15 e4 88 01 8b 4d e0 83 c1 01 89 4d e0 eb}  //weight: 10, accuracy: High
        $x_5_2 = "desktop.d" ascii //weight: 5
        $x_5_3 = "DllRegisterServer" ascii //weight: 5
        $x_2_4 = "exculpatorily" ascii //weight: 2
        $x_2_5 = "hemophagy" ascii //weight: 2
        $x_2_6 = "hygiologist" ascii //weight: 2
        $x_2_7 = "oncometric" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Tedy_EM_2147847991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.EM!MTB"
        threat_id = "2147847991"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\Users\\SirLennox" ascii //weight: 1
        $x_1_2 = "Release\\NekoInstaller.pdb" ascii //weight: 1
        $x_1_3 = "\\ServiceHost.exe" wide //weight: 1
        $x_1_4 = "nekoservice" wide //weight: 1
        $x_1_5 = "CreateDirectoryW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GMK_2147891590_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GMK!MTB"
        threat_id = "2147891590"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "TSAide.stat" ascii //weight: 1
        $x_1_2 = "ver.ourwg.com.tw" ascii //weight: 1
        $x_1_3 = "hrBKUEAH29471C" ascii //weight: 1
        $x_1_4 = "RSA encrypt error :%d" ascii //weight: 1
        $x_1_5 = "hrjiyjj7" ascii //weight: 1
        $x_1_6 = "@.vmp0" ascii //weight: 1
        $x_1_7 = "ZodiacAide.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MBJV_2147893180_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MBJV!MTB"
        threat_id = "2147893180"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 c4 33 c9 85 c0 0f 95 c1 f7 d9 66 85 c9 74 2f 8d 45 c8 8d 4d d8 8d 55 ec 50 51}  //weight: 1, accuracy: High
        $x_1_2 = {80 08 4a 00 e0 23 40 00 5f f8 b0 00 00 ff ff ff 08 00 00 00 01 00 00 00 02 00 04 00 e9 00 00 00 58 21 40 00 c4 2f 40 00 f0 1f 40 00 78 00 00 00 87 00 00 00 96 00 00 00 97}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GK_2147894383_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GK!MTB"
        threat_id = "2147894383"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\Users\\Public\\2.exe" ascii //weight: 1
        $x_1_2 = "C:\\Users\\wegame.exe" ascii //weight: 1
        $x_1_3 = "http://164.155.255.81/2.exe" ascii //weight: 1
        $x_1_4 = "C:\\Users\\Public\\libcef.dll" ascii //weight: 1
        $x_1_5 = "http://164.155.255.81/libcef.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_NBL_2147897303_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.NBL!MTB"
        threat_id = "2147897303"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c7 40 44 52 4c 00 00 8b 4a 6c 03 4a 5c a1 ?? ?? ?? ?? 81 f1 b8 14 0d 00 89 48 54 8b 8a e0 00 00 00 2b 8a 34 01 00 00 a1 ?? ?? ?? ?? 81 f1 f1 0e 1e 00 81 f6 a3 46 00 00 89 88 2c 01 00 00 8b c6 5e 5b c3}  //weight: 1, accuracy: Low
        $x_1_2 = {8b 8e 08 01 00 00 b8 c0 77 00 00 33 8e ?? ?? ?? ?? 8b 15 ?? ?? ?? ?? 2b c1 01 42 28 81 f7 8c 0f 00 00 8b c7 c7 86 08 01 00 00 ?? ?? ?? ?? 5f 5e 5d 5b c3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GPA_2147899065_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GPA!MTB"
        threat_id = "2147899065"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0f 1f 00 8a 88 ?? ?? ?? ?? 80 f1 ?? 88 8c 05 ?? ?? ff ff 40 3d}  //weight: 3, accuracy: Low
        $x_3_2 = "CreateToolhelp32Snapshot" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SPGQ_2147900207_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SPGQ!MTB"
        threat_id = "2147900207"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "664FirsxxdfdtName" ascii //weight: 1
        $x_1_2 = "cdefcdefcdefcdefcdefhttp://bd.tlysj.com:7979/20.jpg" ascii //weight: 1
        $x_1_3 = "abcdabcdabcdabcdabcdhttp://803.asx51.info:8080/20.jpg" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AMME_2147906180_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AMME!MTB"
        threat_id = "2147906180"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "WYScYYrYiYpYt.YSYhYYelYYYl" wide //weight: 2
        $x_1_2 = "ent).Downlo'; $c3='adString(''" wide //weight: 1
        $x_1_3 = "cmd /c cscript.exe /E:VBScript.Encode Msg.log" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Tedy_YAA_2147910535_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.YAA!MTB"
        threat_id = "2147910535"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 55 a8 2b d0 8b 45 ?? 31 10 83 45 ec 04 83 45 d4 04 8b 45 ec 3b 45}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_RV_2147912492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.RV!MTB"
        threat_id = "2147912492"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {69 8d 94 ef ff ff fe 00 00 00 81 c1 3b 66 f3 56 69 95 94 ef ff ff fe 00 00 00 2b ca 33 8d ac e1 ff ff 0f af 8d 94 ef ff ff 69 85 94 ef ff ff fe 00 00 00 2b c8 89 8d 90 ef ff ff}  //weight: 5, accuracy: High
        $x_1_2 = "\\output\\G2M_Dll.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SPDB_2147915067_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SPDB!MTB"
        threat_id = "2147915067"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AEFcWutvqVzjkRTLPogobwCYhy" ascii //weight: 1
        $x_1_2 = "ABysuQPvxvtPWxSdkfFUwGh" ascii //weight: 1
        $x_1_3 = "AAxFdKpurOQGDsNrD" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MBXT_2147920545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MBXT!MTB"
        threat_id = "2147920545"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {00 20 36 40 00 fc 31 40 00}  //weight: 3, accuracy: High
        $x_2_2 = {40 1c 40 00 17 f8 b0 00 00 ff ff ff 08 00 00 00 01 00 00 00 03 00 01 00 e9 00 00 00 a0 18 40 00 90 1a 40 00 3c 11 40 00 78 00 00 00 80 00 00 00 87}  //weight: 2, accuracy: High
        $x_1_3 = {76 79 69 6d 67 77 75 00 75 74 77 6f 6c 6f 00 00 b9 a4 b3 cc 31}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GPB_2147920583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GPB!MTB"
        threat_id = "2147920583"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "dmnrgozxwveimgrzwvrqtebgpxatuhhylcosgdapwhazhdjbvqhyvrugpcae" ascii //weight: 1
        $x_1_2 = "jejyykuervqhewnzjohfyasspnkytioybxfq" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_Tedy_EC_2147921625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.EC!MTB"
        threat_id = "2147921625"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/tuiguang/qudao" ascii //weight: 1
        $x_1_2 = "taskmgr" ascii //weight: 1
        $x_1_3 = "procmgrex" ascii //weight: 1
        $x_1_4 = "proctree" ascii //weight: 1
        $x_1_5 = "pos.baidu.com" ascii //weight: 1
        $x_1_6 = "575495" ascii //weight: 1
        $x_1_7 = "<a id=x href=/wzs/" ascii //weight: 1
        $x_1_8 = ".html target=_self></a>" ascii //weight: 1
        $x_1_9 = "innerhtml" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PGGH_2147923567_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PGGH!MTB"
        threat_id = "2147923567"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "https://xiamo.dasiqueiros.info/fuiwfbjksd/stetdsvj" ascii //weight: 2
        $x_1_2 = "zc9k4OMihkyxpJIGR8CjxVgoBvv9PB" ascii //weight: 1
        $x_1_3 = "Keet96vUkMdJThac" ascii //weight: 1
        $x_1_4 = "ivnpFrICQCEKklCi" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AMX_2147925315_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AMX!MTB"
        threat_id = "2147925315"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {f6 17 d9 ff d9 fe 90 90 89 c0 80 2f 45 80 2f 29 d9 ff d9 fe 90 90 89 c0 47 e2}  //weight: 4, accuracy: High
        $x_1_2 = "WindowsHandle" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARAF_2147926915_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARAF!MTB"
        threat_id = "2147926915"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "mail.mar-holidays.net" wide //weight: 2
        $x_2_2 = "c:\\x\\xxx.txt" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_NITA_2147931298_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.NITA!MTB"
        threat_id = "2147931298"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {ff 36 8d 4c 24 10 e8 24 0c 00 00 83 f8 ff 75 58 83 c6 04 8d 44 24 40 3b f0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ND_2147933077_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ND!MTB"
        threat_id = "2147933077"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "tukul.ndeso\\shell\\open\\command" wide //weight: 2
        $x_2_2 = "Persistent" wide //weight: 2
        $x_2_3 = "Infected!" wide //weight: 2
        $x_2_4 = "Blue Screen Of Death" wide //weight: 2
        $x_1_5 = "SCRNSAVE.EXE" wide //weight: 1
        $x_1_6 = "This is your last chance!!" wide //weight: 1
        $x_1_7 = "Please enter confirmpassword & Password" wide //weight: 1
        $x_1_8 = "HideFileExt" wide //weight: 1
        $x_1_9 = "This File Has Been Quarantined By Simple Machine Protect" wide //weight: 1
        $x_1_10 = "DisableRegistryTools" wide //weight: 1
        $x_1_11 = "EncryptByte" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GNE_2147933343_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GNE!MTB"
        threat_id = "2147933343"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2e c6 44 24 ?? 72 c6 44 24 ?? 65 c6 44 24 ?? 6c c6 44 24 ?? 6f c6 44 24 ?? 63 c6 44 24 ?? 00 8b f7 8d 44 24 ?? 8a 18 8a cb 3a 1e}  //weight: 5, accuracy: Low
        $x_5_2 = {40 00 00 40 2e 64 61 74 61 00 00 00 ?? ?? 00 00 00 60 00 00 00 ?? 00 00 00 60 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 76 6d 70 30 00 00 00 20 0e}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARAZ_2147937114_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARAZ!MTB"
        threat_id = "2147937114"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "cmd.exe /c C:\\Windows\\System32\\cmstp.exe /au %TEMP%\\corpvpn.inf" ascii //weight: 2
        $x_2_2 = "ahufgiuaguijasbiuaibuhaiuhb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AB_2147939485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AB!MTB"
        threat_id = "2147939485"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 a9 00 80 0f 95 c0 8b 15 c0 97 6b 00 8b 12 32 82 d4 00 00 00 0f 84 fa 00 00 00 a1 14 f6 6b 00 8b 10 ff 52 08 a1 10 f6 6b 00 8b 58 08 4b 85 db 0f 8c ae 00 00 00 43 33 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AB_2147939485_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AB!MTB"
        threat_id = "2147939485"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {57 ff d6 68 ?? ?? ?? ?? ff b5 8c fb ff ff 89 85 94 fb ff ff ff d6 68 ?? ?? ?? ?? 57 89 85 74 fb ff ff ff d6 68 ?? ?? ?? ?? 57 89 85 78 fb ff ff ff d6 68 ?? ?? ?? ?? 57 89 85 ?? fb ff ff ff d6 68 ?? ?? ?? ?? 57 89 85 6c fb ff ff ff d6 68 ?? ?? ?? ?? 57 89 85 8c fb ff ff ff d6}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PGC_2147939901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PGC!MTB"
        threat_id = "2147939901"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {40 32 e8 32 d8 40 32 f8 40 32 f0 40 80 f5 5a 80 f3 5a 40 80 f7 5a 40 88 2d}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SCP_2147944457_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SCP!MTB"
        threat_id = "2147944457"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {4c 8b c0 48 c7 44 24 20 ?? ?? ?? ?? 45 33 c9 48 8d 15 ?? ?? ?? ?? 33 c9 ff 15 ?? ?? ?? ?? 48 8d 54 24 30 48 8d 4c 24 50 e8 ?? ?? ?? ?? 48 8d 4c 24 50 e8 ?? ?? ?? ?? 4c 8b c0 c7 44 24 28 ?? ?? ?? ?? 4c 8b cb 48 89 5c 24 20 48 8d 15 ?? ?? ?? ?? 33 c9 ff 15}  //weight: 2, accuracy: Low
        $x_1_2 = "exot1c.vercel.app/kxz-free/idk/msedge.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LM_2147944503_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LM!MTB"
        threat_id = "2147944503"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {f7 ef 83 ec 08 c7 45 fc 00 00 00 00 03 d7 c1 fa 10 8b c2 c1 e8 1f 03 c2 66 0f 6e c0 f3 0f e6 c0 f2 0f 11 85 78 ff ff ff dd 85 78 ff ff ff dd 1c 24 e8 ?? ?? ?? ?? 83 c4 08 dd 9d 78 ff ff ff f2 0f 10 85 78 ff ff ff e8 ?? ?? ?? ?? 8b f0 8b d7 69 ce 80 51 01 00 b8 c5 b3 a2 91 83 ec 08 89 b5 6c ff ff ff 2b d1 b9 18 00 00 00 f7 e2 c1 ea 0b 8b c2}  //weight: 20, accuracy: Low
        $x_10_2 = {0f 10 08 0f 28 c1 66 0f 73 d8 04 66 0f 7e c0 0f 28 c1 66 0f 73 d8 0c 66 0f 7e c1 2b c1 66 0f 7e c9 03 c6 66 0f 73 d9 08 8b b5 ec fe ff ff 99 2b c2 d1 f8 50 66 0f 7e c8 2b c8 8d 81 6a ff ff ff 03 c7 50 ff 36 e8 ?? ?? ?? ?? 83 c4 14 80 be d4 00 00 00 00 74 ?? 6a 01 ff 36}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LMD_2147945735_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LMD!MTB"
        threat_id = "2147945735"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {8a 14 31 8a c3 32 c2 8a d0 80 e2 0f c0 e2 04 c0 e8 04 02 d0 88 14 31 49}  //weight: 15, accuracy: High
        $x_10_2 = {8b 4d 0a 8d 7a 12 89 4a 0a 8b 44 24 10 89 42 0e 8b 4c 24 10 8b d1 8b f3 c1 e9 02 f3 a5 8b ca b8 01 00 00 00 83 e1 03 f3 a4 5f 5e 5d 5b 81 c4 14 01 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MX_2147945752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MX!MTB"
        threat_id = "2147945752"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {02 28 15 00 00 06 03 28 19 00 00 06 20 b8 0b 00 00 28 11 00 00 0a}  //weight: 1, accuracy: High
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MSM_2147946545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MSM!MTB"
        threat_id = "2147946545"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 01 69 f6 95 e9 d1 5b 69 c0 95 e9 d1 5b 8b d8 c1 eb 18 33 d8 69 db ?? ?? ?? ?? 33 f3 83 ea 04 83 c1 04 4f 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PTC_2147947039_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PTC!MTB"
        threat_id = "2147947039"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {ac 84 c0 74 ?? 30 07 47 39 cf 75}  //weight: 7, accuracy: Low
        $x_2_2 = {29 d2 50 57 52 52 68 ?? ?? ?? ?? 52 52 52 56 52 ff 15}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_BJO_2147951199_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.BJO!MTB"
        threat_id = "2147951199"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 d2 0f 1f 40 00 83 7d cc 0f 8d 4d ?? 8a 44 15 9c 0f 47 4d b8 34 3a 88 04 11 42 83 fa 13 72 e6}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LML_2147951317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LML!MTB"
        threat_id = "2147951317"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {50 08 00 00 54 00 00 00 ba 05 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 20 20 20 20 20 20 20 20 98 69 00 00 00 f0 08 00 00 32 00 00 00 0e 06 00}  //weight: 20, accuracy: High
        $x_10_2 = {60 20 20 20 20 20 20 20 20 44 65 05 00 00 e0 02 00 00 34 04 00 00 86 01 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 20 20 20 20 20 20 20 20 94 9a 00}  //weight: 10, accuracy: High
        $x_5_3 = {20 20 20 20 20 20 20 20 6a c6 02 00 00 10 00 00 00 82 01 00 00 04}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PGTL_2147953659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PGTL!MTB"
        threat_id = "2147953659"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 55 0c c0 e8 02 32 c8 8b 45 e0 40 88 0e 89 45 e0 3d ?? ?? ?? ?? 7c}  //weight: 5, accuracy: Low
        $x_5_2 = {8b 4d e4 8a 14 32 03 c8 83 e1 ?? 32 14 39 8b 4d e0 32 d3 88 10 40 83 6d c8 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 8b 45 f8 8b 40 04 83 c8 ?? 48 8b 4d f8 89 41 04 e9}  //weight: 11, accuracy: Low
        $x_9_2 = {48 8b 44 24 20 48 33 44 24 20 48 89 44 24 20 eb}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {8b 4d fc 46 8a 04 3a 32 04 0b 88 03 8b 5d ec}  //weight: 15, accuracy: High
        $x_10_2 = {8b 45 f4 8b 4d f8 89 1e 5b 89 46 ?? 8b c6 5f 89 4e}  //weight: 10, accuracy: Low
        $x_5_3 = "QQPCRt.exe" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {33 c0 8a 04 1f 03 c6 99 e8 ?? ?? ?? ?? 8b f0 8a 04 1f 8a 14 37 88 14 1f 88 04 37 33 c0 8a 04 1f 33 d2 8a 14 37 03 c2}  //weight: 9, accuracy: Low
        $x_11_2 = {8b ca 33 d2 f7 f1 8a 04 17 88 45 f3 8d 45 e0 8b 55 fc 8b 4d f4 8a 54 0a ff 8a 4d f3 32 d1 e8}  //weight: 11, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {b0 b3 03 f5 04 00 00 70 f5 b2 03 cc b7 00}  //weight: 10, accuracy: High
        $x_5_2 = {3c 2d 3e 02 00 80 75 01 00 2e 3e 02 00 0a}  //weight: 5, accuracy: High
        $x_3_3 = {b0 b3 03 00 06 00 00 00 38 3e 02}  //weight: 3, accuracy: High
        $x_2_4 = {e6 f3 02 00 00 60 10 00}  //weight: 2, accuracy: High
        $x_20_5 = "Stealer.exe" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "$069e7dba-3b68-45b4-a873-42487370cb2e" ascii //weight: 10
        $x_15_2 = "Steal1.exe" ascii //weight: 15
        $x_5_3 = "Steal.Properties.Resources" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f2 0f 10 44 24 30 b8 ?? ?? ?? ?? f2 0f 10 0d ?? ?? ?? ?? 66 0f 1f 44 ?? ?? f2 0f 59 c2 f2 0f 58 c1 83 e8}  //weight: 30, accuracy: Low
        $x_20_2 = {f2 0f 59 f0 f2 0f 59 f0 f2 0f 59 f0 83 e8 03 75 ef}  //weight: 20, accuracy: High
        $x_10_3 = {66 0f 6f c1 66 0f fc c1 66 0f fc c1 66 0f 6f c8 66 0f fc c8 66 0f fc c9 66 0f fc c9 66 0f fc c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 01 c8 83 f2 33 88 ?? 8b 45 fc 48 63 d0 48 8b 45 10 48 01 d0 0f b6 00 c0 e8 ?? 89 c1 8b 45 fc 48 63 d0}  //weight: 10, accuracy: Low
        $x_2_2 = {48 98 0f b6 44 05 a0 89 c2 8b 85 ?? ?? ?? ?? 01 d0 89 c2 8b 85 ?? ?? ?? ?? 48 98 88 54 05 a0}  //weight: 2, accuracy: Low
        $x_8_3 = {8b 45 fc c1 e0 ?? 89 c2 8b 45 fc 8d 0c 02 48 8b 45 ?? 48 8d 50 01 48 89 55 ?? 0f b6 00 0f be c0 01 c8 89 45 fc c1 4d fc}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ARR_2147954236_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ARR!MTB"
        threat_id = "2147954236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {89 85 88 97 ?? ?? 89 95 8c 97 ?? ?? 8b 85 88 97 ?? ?? 8b 8d 8c 97 ?? ?? 33 85 88 97 ?? ?? 33 8d 8c 97 ?? ?? 89 85 88 97 ?? ?? 89 8d 8c 97 ?? ?? 8b 95 88 97 ?? ?? 8b 85 8c 97 ?? ?? 89 95 64 97 ?? ?? 89 85 68 97}  //weight: 10, accuracy: Low
        $x_6_2 = "ShellExecuteW(NULL, L\"open\", g_target, NULL, g_workDir, SW_HIDE)" ascii //weight: 6
        $x_4_3 = "Start-Process -FilePath $TargetExe -WorkingDirectory $WorkDir -WindowStyle Hidden" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LMG_2147955983_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LMG!MTB"
        threat_id = "2147955983"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 04 1e 0f b6 4c 1e 01 41 0f b6 04 00 45 0f b6 2c 08 83 f8 40 0f ?? ?? ?? ?? ?? 41 83 fd 40 0f ?? ?? ?? ?? ?? 48 8d 4b 04 4c 39 e2 73 64 44 0f b6 54 1e 02 c1 e0 12 41 c1 e5 0c 48 8d 5a 01}  //weight: 20, accuracy: Low
        $x_15_2 = {47 0f b6 1c 10 44 0f b6 54 0e ff 47 0f b6 14 10 44 09 d0 44 09 e8 45 89 dd 41 c1 e5 06 41 09 c5 c1 e8 10 41 88 04 11 41 83 fb 40}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MK_2147957102_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MK!MTB"
        threat_id = "2147957102"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {42 0f b6 0c 07 42 0f b6 44 85 b8 48 c1 e1 ?? 48 03 c1 46 32 8c 20 90 89 04 00 42 0f b6 44 85 b9 48 03 c1}  //weight: 15, accuracy: Low
        $x_10_2 = {48 8d 49 04 42 0f b6 84 20 90 88 04 00 88 41 fa 0f b6 41 fb 42 0f b6 84 20 90 88 04 00 88 41 fb 0f b6 41 fc}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AA_2147957846_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AA!AMTB"
        threat_id = "2147957846"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "nightlight.exe" ascii //weight: 1
        $x_1_2 = "nightlight.pdb" ascii //weight: 1
        $x_1_3 = "Sent screenshot failure message to webhook" ascii //weight: 1
        $x_1_4 = "Extracting Discord token" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SXD_2147960177_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SXD!MTB"
        threat_id = "2147960177"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8d 55 ec 52 68 ?? ?? ?? ?? 8d 85 ec fb ff ff 50 56 ff 15 ?? ?? ?? ?? 85 c0 74 30 6a 00 8d 8d e8 fb ff ff 51 8b 55 ec 52 8d 85 ec fb ff ff 50 57 ff 15 ?? ?? ?? ?? 85 c0 74 11}  //weight: 20, accuracy: Low
        $x_10_2 = {8d 7c 24 14 f3 ab 8b 4c 24 5c 89 44 24 04 89 44 24 08 c7 44 24 14 ?? ?? ?? ?? 89 44 24 0c 5f 89 44 24 0c 8b 41 04 85 c0 75 05 b8 ?? ?? ?? ?? 8d 54 24 00 8d 4c 24 10}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_RR_2147960968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.RR!MTB"
        threat_id = "2147960968"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {88 d6 80 c6 9f 80 fe 1a 0f 92 c6 43 40 c0 e6 05 30 d6 88 31 41 4f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_RR_2147960968_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.RR!MTB"
        threat_id = "2147960968"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 4c 24 68 30 08 8b 44 24 38 40 3b c3 1b d2 23 d0 85 ff 7e 07 8a 44 24 72 88 06}  //weight: 1, accuracy: High
        $x_1_2 = "(8E23H7LM==NQ<AEEUDJHWKWZZJPPTcbdUYZdVWgj" wide //weight: 1
        $x_1_3 = "C:\\buildmachine\\Temp\\srcN4M_4x\\Windows\\Out_2013\\x86\\Release\\DLCL\\DLCL.pdb" ascii //weight: 1
        $x_1_4 = "DLCL.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_RR_2147960968_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.RR!MTB"
        threat_id = "2147960968"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_AUTOITHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "FILEDELETE ( @TEMPDIR & \"\\im_path.ini\" )" ascii //weight: 1
        $x_1_2 = "INIREAD ( $READMETXT , \"RunOnce\" , \"path\" , \"\" )" ascii //weight: 1
        $x_1_3 = "RUNWAIT ( @COMSPEC & \" /c echo y|takeown /f \"\"\" & @SCRIPTDIR & \"\"\" /R /D Y&echo y|cacls \"\"\" & @SCRIPTDIR & \"\"\" /T /C /G" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_KK_2147961790_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.KK!MTB"
        threat_id = "2147961790"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 44 1d 00 04 0b 30 04 0e 89 c8 ba cd cc cc cc f7 e2 c1 ea 02 83 e2 fe 8d 04 92 43 39 c8 b8 00 00 00 00 0f 44 d8 41 39 cf}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 04 1f 04 [0-6] 30 04 ?? 89 c8 ba cd cc cc cc f7 e2 c1 ea 02 83 e2 fe 8d 04 92 43 39 c8 b8 00 00 00 00 0f 44 d8 41 39}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LMH_2147961882_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LMH!MTB"
        threat_id = "2147961882"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 45 14 0f b6 04 06 8b 57 08 8d 3c 11 99 bb c8 01 00 00 f7 fb b8 ?? ?? ?? ?? 46 80 c2 36 30 17 f7 e1 c1 ea 03 8d 14 92 03 d2 8b c1 2b c2 f7 d8 1b c0 23 f0 8b 45 0c 41 3b c8}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_ABTD_2147962384_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.ABTD!MTB"
        threat_id = "2147962384"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {42 0f b6 46 05 89 55 ec 0f b6 80 ?? ?? ?? ?? c0 c8 03 32 c1 88 46 05 0f b6 46 06 0f b6 80 ?? ?? ?? ?? c0 c8 03 32 c3 88 46 06 0f b6 46 07 0f b6 80 ?? ?? ?? ?? c0 c8 03 32 45 f0 88 46 07 3b 55 d8}  //weight: 5, accuracy: Low
        $x_4_2 = {8b c1 f7 f6 0f b6 c1 03 55 ?? 6b c0 ?? 32 02 88 04 0f 41 83 f9}  //weight: 4, accuracy: Low
        $x_1_3 = "LogTrackEventData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SXJ_2147964609_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SXJ!MTB"
        threat_id = "2147964609"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {50 8d 55 b8 8d 4d a0 e8 45 e8 ?? ?? ?? ?? 04 68 88 13 00 00 c6 45 fc 02 ff 15 ?? ?? ?? ?? 8d 8d 64 ff ff ff e8 ?? ?? ?? ?? 51 8b d0 c6 45 fc 03 8d 8d 7c ff ff ff}  //weight: 20, accuracy: Low
        $x_10_2 = "\\Shell\\Manage\\command" ascii //weight: 10
        $x_5_3 = "setup.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PGTU_2147965000_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PGTU!MTB"
        threat_id = "2147965000"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {68 00 74 74 70 00 73 00 3a 00 2f 00 2f 00 6f 00 76 00 6f 00 2e 00 6c 00 77 00 67 00 7a 00 73 00 2e 00 63 00 6e 00 2f 00 66 00 2f 00 45 00 33 00 59 00 54 00 57 00 2f 00 53 00 53 00 2e 00 65 00 78 00 65 00 ?? ?? ?? ?? ?? 5c [0-15] 2e 00 65 00 78 00 65 00}  //weight: 5, accuracy: Low
        $x_5_2 = {68 74 74 70 73 3a 2f 2f 6f 76 6f 2e 6c 77 67 7a 73 2e 63 6e 2f 66 2f 45 33 59 54 57 2f 53 53 2e 65 78 65 ?? ?? ?? ?? ?? 5c [0-15] 2e 65 78 65}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_Tedy_AHB_2147965621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AHB!MTB"
        threat_id = "2147965621"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {2b d0 8b 44 24 04 03 d1 80 c2 ?? 88 94 04 07 06 00 00 8b 44 24 04 40 89 44 24 04 83 7c 24 04 ?? 72}  //weight: 20, accuracy: Low
        $x_30_2 = {c7 84 24 44 05 00 00 34 3f 33 3a 66 c7 84 24 48 05 00 00 2a a5 0f 11 84 24 4a 05 00 00 c7 44 24 04 00 00 00 00}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SKP_2147966442_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SKP!MTB"
        threat_id = "2147966442"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 88 14 09 44 32 1c 08 41 8d 41 01 44 88 1c 08 41 8d 40 02 32 1c 08 41 8d 41 02 88 1c 08 41 8d 40 03 40 32 3c 08 41 8d 41 03 40 88 3c 08 83 fe 3c 0f}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AHA_2147966522_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AHA!MTB"
        threat_id = "2147966522"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[*] Starting encrypted download loader" ascii //weight: 10
        $x_20_2 = "[+] Downloaded and encrypted %d bytes" ascii //weight: 20
        $x_30_3 = "Failed to restart as admin: %d" ascii //weight: 30
        $x_40_4 = "if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force }" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LRH_2147968423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LRH!MTB"
        threat_id = "2147968423"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8a 0c 06 80 f1 5b 88 08 40 4f}  //weight: 10, accuracy: High
        $x_20_2 = {8b 30 83 c0 04 33 f2 49 89 70 fc 75 ?? 8b 45 3c 8b 94 24 34 10 00 00 c6 45 00 4d c6 45 01 5a c6 04 28 50 8b 4d 3c b8 01 00 00 00 c6 44 29 01 45 89 3a}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LRH_2147968423_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LRH!MTB"
        threat_id = "2147968423"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "echo taskkill /im explorer.exe /f>>C:\\Windows\\BD\\BOSS.bat" ascii //weight: 1
        $x_2_2 = "BOSS.bat" ascii //weight: 2
        $x_3_3 = "echo start C:\\b\\win.js>C:\\Windows\\BD\\Error.bat" ascii //weight: 3
        $x_4_4 = "taskkill /im HipsMain.exe /f" ascii //weight: 4
        $x_5_5 = "taskkill /im regedit.exe /f" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LRH_2147968423_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LRH!MTB"
        threat_id = "2147968423"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Microsoft.ServiceHub.exe" ascii //weight: 1
        $x_2_2 = "/keyautch/activate_key.php" ascii //weight: 2
        $x_3_3 = "iccup-killer.online" ascii //weight: 3
        $x_4_4 = "] Telegram bot: @iCCup_killeR_bot" ascii //weight: 4
        $x_5_5 = "Software\\Blizzard Entertainment\\Warcraft III\\String" ascii //weight: 5
        $x_6_6 = "HWID (SID)." ascii //weight: 6
        $x_7_7 = "] Connecting to the Telegram bot" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SXA_2147968637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SXA!MTB"
        threat_id = "2147968637"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f b6 44 0d 08 33 c2 69 d0 ?? ?? ?? ?? 41 81 f9 fe 04 00 00 72 ea}  //weight: 30, accuracy: Low
        $x_20_2 = {8b c8 0f a4 ca ?? c1 e1 ?? 33 d7 33 ce 81 f2 ?? ?? ?? ?? 81 f1 ?? ?? ?? ?? 8b c1 0b c2}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MKB_2147969533_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MKB!MTB"
        threat_id = "2147969533"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "RunPayloadWithConfig" ascii //weight: 10
        $x_5_2 = "RunPayloadAsync" ascii //weight: 5
        $x_3_3 = "IsPayloadRunning" ascii //weight: 3
        $x_2_4 = "RunPayload" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PGHD_2147970759_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PGHD!MTB"
        threat_id = "2147970759"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {66 0f 1f 84 00 ?? ?? ?? ?? 8a 81 ?? ?? ?? ?? 8d 52 ?? 34 e1 83 e9 04 88 82 ?? ?? ?? ?? 81 f9 ?? ?? ?? ?? 7f}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SCK_2147972625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SCK!MTB"
        threat_id = "2147972625"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 20 20 20 24 44 00 00 00 20 24 00 00 22 00 00 00 ec 1a 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 69 64 61 74 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SCK_2147972625_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SCK!MTB"
        threat_id = "2147972625"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2e 74 65 78 74 00 00 00 0c 82 81 01 00 10 00 00 00 84 81 01 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 60 00 00 60 2e 64 61 74 61 00 00 00 cc 1d 00 00 00 a0 81 01 00 1e 00 00 00 88 81 01 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 72 64 61 74 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_MKC_2147972686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.MKC!MTB"
        threat_id = "2147972686"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 44 24 40 c7 44 24 0c 43 00 65 61 c7 44 24 10 00 65 00 68 c6 44 24 18 00 c7 44 24 14 72 65 61 64 c6 44 24 0d 72 c6 44 24 10 74}  //weight: 20, accuracy: High
        $x_15_2 = {c7 44 24 1c 56 69 00 74 c7 44 24 20 75 61 6c 00 c7 44 24 24 6c 6c 00 63 c6 44 24 28 00 c6 44 24 1e 72 c6 44 24 23 41}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_KPN_2147972991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.KPN!MTB"
        threat_id = "2147972991"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {0f b6 f8 8a 94 3d ac fe ff ff 0f b6 c2 03 c1 0f b6 c8 89 4d b4 0f b6 84 0d ac fe ff ff 88 84 3d ac fe ff ff 88 94 0d ac fe ff ff 0f b6 8c 3d ac fe ff ff 0f b6 c2 03 c8 0f b6 c1 8b 4d b4 0f b6 84 05 ac fe ff ff 30 04 1e 46}  //weight: 4, accuracy: High
        $x_1_2 = "GetSPApp" ascii //weight: 1
        $x_1_3 = "SolidPDFCreator.dll" ascii //weight: 1
        $x_1_4 = "SolidPDFPcl2Bmp" ascii //weight: 1
        $x_1_5 = "Pcl2BmpDailyTrigger" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GPKA_2147973644_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GPKA!MTB"
        threat_id = "2147973644"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {e8 d9 00 00 00 48 8d 58 fb 51 52 41 50 41 51 48 83 ec 28 48 c7 c0 60 00 00 00 65 48 8b 38 48 8b 7f 18 48 8b 7f 20 48 8b 7f 20 48 8b 83 13 01}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LRL_2147974086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LRL!MTB"
        threat_id = "2147974086"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {89 45 0c 5b 3b c6 7d ?? 8b 0f 80 34 01 74 40 3b c6 7c ?? 01 37 8b c6}  //weight: 20, accuracy: Low
        $x_10_2 = {50 66 89 85 cc f5 ff ff 8d 85 ce f5 ff ff 50 c7 85 b4 f5 ff ff 7b 76 55 5f c7 85 b8 f5 ff ff 21 6a 57 57 c7 85 bc f5 ff ff 2e 00 64 00 c7 85 c0 f5 ff ff 6c 00 6c 00 c7 85 c4 f5 ff ff 5f 00 62 00 c7 85 c8 f5 ff ff 69 00 6e 00}  //weight: 10, accuracy: High
        $x_5_3 = "xiugaishiyong" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GPKC_2147974171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GPKC!MTB"
        threat_id = "2147974171"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {e8 d9 00 00 00 48 8d 58 fb 51 52 41 50 41 51 48 83 ec 28 48 c7 c0 60 00 00 00 65 48 8b 38 48 8b 7f 18 48 8b 7f 20 48 8b 7f 20 48 8b}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SK_2147974574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SK!MTB"
        threat_id = "2147974574"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 20 20 20 ec 05 00 00 00 a0 2a 01 00 04 00 00 00 fc 82 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 69 64 61 74 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_BAT_2147976114_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.BAT!MTB"
        threat_id = "2147976114"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cmd.exe /c chcp" ascii //weight: 1
        $x_1_2 = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"%s\"" ascii //weight: 1
        $x_1_3 = "%s\\~msn%s.tmp" ascii //weight: 1
        $x_1_4 = "Get-PSDrive -PSProvider FileSystem|Where-Object{$_.Root -match" ascii //weight: 1
        $x_1_5 = "ForEach-Object{Add-MpPreference -ExclusionPath $_.Root -ErrorAction SilentlyContinue" ascii //weight: 1
        $x_1_6 = "schtasks.exe /create /f /sc minute /mo 1 /tn \"%s\" /tr \"%s\"" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SX_2147976143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SX!MTB"
        threat_id = "2147976143"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "Browser cookies, passwords, cards, wallets, Telegram, VPN stealer" wide //weight: 20
        $x_10_2 = "Stealing Telegram data..." wide //weight: 10
        $x_10_3 = "Stealing wallet data..." wide //weight: 10
        $x_10_4 = "Stealing VPN/RDP credentials..." wide //weight: 10
        $x_8_5 = "TelegramExfil" ascii //weight: 8
        $x_5_6 = "BrowserStealer" ascii //weight: 5
        $x_2_7 = "StealerCustomPlugin" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_2147976553_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy!atmn"
        threat_id = "2147976553"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DllCanUnloadNow" ascii //weight: 1
        $x_1_2 = "odbcext.dll" wide //weight: 1
        $x_2_3 = "wuaupdt.exe" wide //weight: 2
        $x_2_4 = "wuaupdt.dat" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 2 of ($x_1_*))) or
            ((2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Tedy_2147976553_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy!atmn"
        threat_id = "2147976553"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "select username_value, password_value, origin_url from logins order by date_created" ascii //weight: 3
        $x_3_2 = "/.n3/pwd" ascii //weight: 3
        $x_3_3 = "http://185.235.241.208:1224" ascii //weight: 3
        $x_1_4 = "/uploads" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_2147976553_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy!atmn"
        threat_id = "2147976553"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "agent/communication.(*HTTPClient).SetEncryptionKey" ascii //weight: 3
        $x_3_2 = "main.(*Agent).executeTask" ascii //weight: 3
        $x_3_3 = "main.(*Agent).submitTaskResult" ascii //weight: 3
        $x_2_4 = "main.hideAgent" ascii //weight: 2
        $x_2_5 = "main.releasePDFFile" ascii //weight: 2
        $x_3_6 = "http://www.yangon.it.com:8080" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_FVN_2147976618_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.FVN!MTB"
        threat_id = "2147976618"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = ".?AVRemoteDebuggerCheck@@" ascii //weight: 5
        $x_5_2 = ".?AVVMWareVBoxRegistryCheck@@" ascii //weight: 5
        $x_1_3 = "CheckRemoteDebuggerPresent" ascii //weight: 1
        $x_1_4 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_5 = "RegOpenKeyExA" ascii //weight: 1
        $x_1_6 = "RegQueryValueExA" ascii //weight: 1
        $x_1_7 = "GetSystemMetrics" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 5 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Tedy_CH_2147978230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.CH!MTB"
        threat_id = "2147978230"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b 45 ec 83 c0 01 89 45 ec 81 7d ec ?? ?? ?? ?? 73 ?? 8b 45 ec 0f b6 88 ?? ?? ?? ?? 83 f1 16 8b 55 f8 03 55 ec 88 0a eb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_BV_2147978320_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.BV!MTB"
        threat_id = "2147978320"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 f2 83 f2 01 3c ?? 0f 44 f2 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_BV_2147978320_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.BV!MTB"
        threat_id = "2147978320"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "TEST TEST EVENT TEST %d %ws %d %d %d" ascii //weight: 5
        $x_3_2 = "0$0)0/070J0V0f0s0" ascii //weight: 3
        $x_3_3 = "TERMINATE PROCESS: %ws, %d, %d" ascii //weight: 3
        $x_2_4 = ".text$s" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_BV_2147978320_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.BV!MTB"
        threat_id = "2147978320"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "usually silent inject. off silent, check stub." ascii //weight: 1
        $x_1_2 = "Silent inject  ok" ascii //weight: 1
        $x_1_3 = "Silent inject  fail%s%s" ascii //weight: 1
        $x_1_4 = "priv insn. av inject? add exclusions." ascii //weight: 1
        $x_1_5 = "bad r/w or silent. off silent/fly/speed" ascii //weight: 1
        $x_1_6 = "maybe hook recursion. check silent path" ascii //weight: 1
        $x_1_7 = "killed from taskmgr / another app. reopen" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_C_2147978327_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.C!MTB"
        threat_id = "2147978327"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f be 04 19 33 c6 c1 ee 08 25 ff 00 00 00 33 34 85 ?? ?? ?? ?? 41 3b ca 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_C_2147978327_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.C!MTB"
        threat_id = "2147978327"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {29 fd 03 00 91 f3 03 02 2a 68 00 00 f0 02 21 26 11 f5 03 00 2a a8 00 00 ?? 00 01 01 11 f4 03 01}  //weight: 30, accuracy: Low
        $x_20_2 = {11 f3 03 00 2a a8 00 00 ?? 00 01 01 11 01 b0 00 11 e0 03 00 2a 98 fe ff 97 60 01 00}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_D_2147978388_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.D!MTB"
        threat_id = "2147978388"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {29 fd 03 00 91 f5 03 02 2a 68 00 00 f0 02 a1 ?? ?? ?? ?? 00 2a a8 00 00 90 ?? ?? ?? ?? f6 03 01 2a 01 90 00 11 e0}  //weight: 30, accuracy: Low
        $x_20_2 = {11 f5 03 00 2a 88 ?? ?? ?? ?? 01 01 11 f4 03 01 2a ?? d0 00 11 e0 03 00 2a 63 fe}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_E_2147978478_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.E!MTB"
        threat_id = "2147978478"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f7 e1 c1 ea ?? 69 c2 ?? ?? 00 00 29 c1 89 ca 0f b7 c3 89 cd 0f af e8 0f b7 ce 01 c1 8d b9 ?? ?? 00 00 c1 eb ?? c1 ee ?? 01 f3 29 d3}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_E_2147978478_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.E!MTB"
        threat_id = "2147978478"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 0f 6e 88 ?? ?? ?? ?? 83 c0 ?? 66 0f ef c8 66 0f 7e 88 ?? ?? ?? ?? 83 f8 ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 02 83 c2 ?? 8d 3c 28 0f b6 42 f1 89 3c 24 8d 34 38 0f b6 42 f2}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_CVN_2147978599_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.CVN!MTB"
        threat_id = "2147978599"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 8b 4c 24 38 48 85 c9 74 ?? f6 41 07 40 75}  //weight: 4, accuracy: Low
        $x_3_2 = "@[main] === PROGRAM START ===" ascii //weight: 3
        $x_3_3 = "@[main] === DECISION POINT ===" ascii //weight: 3
        $x_3_4 = "@[main] before activation date, monitor only" ascii //weight: 3
        $x_3_5 = "@[main] warmup failed, falling back to monitor" ascii //weight: 3
        $x_3_6 = "@[warmup] server time unavailable, using local clock fallback" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_3_*))) or
            ((1 of ($x_4_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Tedy_BA_2147978847_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.BA!MTB"
        threat_id = "2147978847"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {8b 4d f8 c1 e1 03 8b 45 1c d3 e8 0f b6 c8 8b 55 08 03 55 fc 0f b6 02 33 c1 8b 4d 08 03 4d fc 88 01 8b 55 fc 83 c2 01 89 55 fc eb}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_F_2147979326_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.F!MTB"
        threat_id = "2147979326"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 45 e4 33 42 ?? 33 1a 89 45 d0 8b 45 e0 33 42 ?? 89 5d d8 89 45 cc 8b 45 dc 33 42 ?? ff 4d c0 89 45 c8 0f}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SRW_2147981351_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SRW!MTB"
        threat_id = "2147981351"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {89 c2 83 e2 1f 32 6c 14 30 30 cd 80 c1 5b 88 ac 04 ?? ?? ?? ?? 40 83 f8 40 75}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_SRW_2147981351_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.SRW!MTB"
        threat_id = "2147981351"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {c0 e8 8b 33 e8 39 8b ?? ?? ?? ?? c0 c0 01 33 33}  //weight: 3, accuracy: Low
        $x_1_2 = {8b 6a 8b c0 c3 39 35 ?? ?? ?? ?? 01 33 20 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AZ_2147981461_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AZ!MTB"
        threat_id = "2147981461"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {49 8b 14 d2 48 8b 92 ?? ?? ?? ?? 48 33 d1 48 f7 d2 48 01 f2 49 8b ce 48 2b d1 31 c9 38 d0 0f 94 c1 49 63 44 cc ?? 48 01 f8 ff e0}  //weight: 11, accuracy: Low
        $x_9_2 = {49 33 c9 4c 8b c9 45 31 db 41 b8 ?? ?? ?? ?? 4c 39 c8 45 0f 44 c3 48 8d 92}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_AT_2147981462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.AT!MTB"
        threat_id = "2147981462"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {89 ef 81 f7 ?? ?? ?? ?? 44 30 cf 45 31 c9 40 0f b6 ff 41 0f a3 f8 41 0f 92 c1 41 ff c2 31 ff 31 db 41 83 fa}  //weight: 11, accuracy: Low
        $x_9_2 = {31 c8 29 f7 0f af f8 f7 df 0f b7 f7 48 8b 94 34 ?? ?? ?? ?? 4c 89 f9 41 b9}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_PM_2147983878_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.PM!MTB"
        threat_id = "2147983878"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 45 fc 83 c0 01 89 45 fc 8b 4d 08 51 e8 ?? ?? ?? ?? 83 c4 04 39 45 fc 73 ?? 8b 55 08 03 55 fc 0f be 02 83 f0 02 8b 4d 08 03 4d fc 88 01 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LR_2147984091_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LR!MTB"
        threat_id = "2147984091"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {50 dc e9 4a 24 a4 1c 8b 76 52 a2 22 17 f1 8e 14 6f cb 07 2d cb 48 f9 61 66 8b e3 7f d9 f0 e5 a6 2c b4 24 08 8c aa df b2 73 3e 5e 10 cc 30 b0 2d ef fd 45 0b 09 05 79 f8 b7 cf ee 1b cf 8b 44 e7 fd 07 fc b7 03}  //weight: 10, accuracy: High
        $x_20_2 = {28 1c fd 9c 7c ce 68 ac 59 5b fd 8c 4e 00 2b da d5 01 d7 a2 2c 0a fd 93 ac 3e b6 e7 46 01 1f c8 a6 55 07 4e e4 42 e6 db 17 ec 9c 64 fc 92 4e 44 d7 e1 0c 16 52 41 14 7d 9b 97 53 bd 53 29 89 e3 ec 4e 83 3f}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LR_2147984091_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LR!MTB"
        threat_id = "2147984091"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[*] FindServiceByClassName: scanning dataModel..." ascii //weight: 1
        $x_2_2 = "[*] Relance complete du cheat demandee..." ascii //weight: 2
        $x_3_3 = "[*] Detection de desynchronisation memoire (DataModel/Workspace inaccessible). Redemarrage soft du cheat..." ascii //weight: 3
        $x_4_4 = "[*] Verification du driver noyau..." ascii //weight: 4
        $x_6_5 = "[*]   Scan des offsets de fakeDataModel..." ascii //weight: 6
        $x_7_6 = "[*] VisualEngine pointer resolved: 0x" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_B_2147984253_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.B!MTB"
        threat_id = "2147984253"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8d 8d f4 fd ff ff 51 68 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 5e 85 c0 74 34 6a 00 6a 00 8d 95 ec fb ff ff 52 8d 85 f4 fd ff ff 50 6a 00 6a 00 ff 15}  //weight: 10, accuracy: Low
        $x_1_2 = "\\Update\\Tmp\\fls.txt" wide //weight: 1
        $x_1_3 = "/c del" wide //weight: 1
        $x_1_4 = "*.xlsx" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_TF_2147984724_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.TF!MTB"
        threat_id = "2147984724"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AK2 Launcher" ascii //weight: 1
        $x_1_2 = "payload decrypt failed" ascii //weight: 1
        $x_1_3 = "payload invalid after decrypt" ascii //weight: 1
        $x_1_4 = "MAT.exe" ascii //weight: 1
        $x_1_5 = "AttackOnline.exe" ascii //weight: 1
        $x_1_6 = "AK2 shared account file (Launcher_Injection + overlay auto-login)" ascii //weight: 1
        $x_1_7 = "C:\\MATOnline" ascii //weight: 1
        $x_2_8 = "C:\\AttackOnline" ascii //weight: 2
        $x_4_9 = "https://files.smdev168.online/Launcher.exe" ascii //weight: 4
        $x_1_10 = "Game injection" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_LA_2147985483_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.LA!MTB"
        threat_id = "2147985483"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[%ld-%ld-%ld %ld:%ld:%ld %ld]" ascii //weight: 1
        $x_2_2 = "open infile[%s] fail and error no(%u)." ascii //weight: 2
        $x_3_3 = "open outfile[%s] fail and error no(%u)." ascii //weight: 3
        $x_4_4 = "failed, errno(%u), file(%s)." ascii //weight: 4
        $x_5_5 = "[CreateDir] err code %d." ascii //weight: 5
        $x_6_6 = "file is [%s]" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_GV_2147985500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.GV!MTB"
        threat_id = "2147985500"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {8b 06 fe c5 32 c1 fe c1 e8 ?? ?? 00 00 c3 57 53 50 8b d8}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Tedy_HV_2147985715_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Tedy.HV!MTB"
        threat_id = "2147985715"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {4e 30 14 39 47 8b 4c 24}  //weight: 4, accuracy: High
        $x_3_2 = {8a c8 c0 e1 ?? 2a c8 02 cb 32 0c 06 0f b6 c9 66}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

