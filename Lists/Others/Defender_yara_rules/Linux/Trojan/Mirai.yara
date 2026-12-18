rule Trojan_Linux_Mirai_2147740141_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai!MTB"
        threat_id = "2147740141"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/bin/busybox ESTELLA" ascii //weight: 1
        $x_1_2 = "chmod 777 .load;" ascii //weight: 1
        $x_1_3 = "killall -9 busybox telnetd" ascii //weight: 1
        $x_1_4 = "echo -e \"/bin/busybox telnetd -p9000 -l/bin/sh" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_SP_2147745811_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.SP!MSR"
        threat_id = "2147745811"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "attack_get_opt_int" ascii //weight: 1
        $x_1_2 = "killer_kill_by_port" ascii //weight: 1
        $x_1_3 = "attack_method_std" ascii //weight: 1
        $x_1_4 = "killer_pid" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Linux_Mirai_B_2147745823_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.B!MTB"
        threat_id = "2147745823"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "attack_method.c" ascii //weight: 1
        $x_1_2 = "attack_kill_all" ascii //weight: 1
        $x_1_3 = "killer_realpath" ascii //weight: 1
        $x_1_4 = "killer_kill_by_port" ascii //weight: 1
        $x_1_5 = "attack_get_opt_ip" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_C_2147745826_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.C!MTB"
        threat_id = "2147745826"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/lumi/fmw.php?c=" ascii //weight: 1
        $x_1_2 = "/var/tmp/dnssmasq" ascii //weight: 1
        $x_1_3 = "mops" ascii //weight: 1
        $x_1_4 = "/usr/bin/dnssmasq" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_A_2147746220_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.A!MTB"
        threat_id = "2147746220"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {03 10 c0 e3 04 20 91 e4 03 30 10 e2 00 00 63 e2 04 00 00 0a ff 20 82 e3 01 30 53 e2 ff 2c 82 c3 01 30 53 e2 ff 28 82 c3 ff 00 12 e3 ff 0c 12 13 ff 08 12 13 ff 04 12 13 04 00 80 12 04 20 91 14 f8 ff ff 1a ff 00 12 e3 01 00 80 12 ff 0c 12 13 01 00 80 12 ff 08 12 13 01 00 80 12 0e f0 a0 e1}  //weight: 2, accuracy: High
        $x_2_2 = "FUCKT/" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_G_2147751579_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.G!MTB"
        threat_id = "2147751579"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {77 67 65 74 25 32 30 68 74 74 70 25 33 41 25 32 46 25 32 46 [0-16] 25 32 46 73 68 69 69 6e 61 2e 61 72 6d 25 33 42 63 68 6d 6f 64 25 32 30 37 37 37 25 32 30 73 68 69 69 6e 61 2e 61 72 6d}  //weight: 2, accuracy: Low
        $x_1_2 = {77 67 65 74 20 68 74 74 70 3a 2f 2f [0-16] 2f 73 68 69 69 6e 61 2e 73 68}  //weight: 1, accuracy: Low
        $x_1_3 = "GET /shell?cd%20%2Ftmp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_L_2147752889_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.L!MTB"
        threat_id = "2147752889"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/bin/busybox CORONA" ascii //weight: 1
        $x_1_2 = "Protecting your device from further infections" ascii //weight: 1
        $x_1_3 = "t0talc0ntr0l4" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_M_2147757324_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.M!MTB"
        threat_id = "2147757324"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/tmui/locallb/workspace/tmshCmd.jsp" ascii //weight: 1
        $x_1_2 = "/linuxki443/experimental/vis/ki443vis.php" ascii //weight: 1
        $x_1_3 = "diag_ping_admin_en.asp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_Z_2147759064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.Z!MTB"
        threat_id = "2147759064"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {d0 4d e2 0c c0 9d e5 0c 30 4c e2 02 00 53 e3 14 30 8d e2 00 30 8d e5 10 30 9d e5 0c 10 a0 e1 03 20 a0 e1 01 00 00 8a 0f 00 00 eb 0a 00 00 ea 03 20 a0 e1 0c 10 a0 e1 37 00 90 ef 01 0a 70 e3 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_YB_2147761399_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.YB!MTB"
        threat_id = "2147761399"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "dotheneedfull.xyz" ascii //weight: 4
        $x_1_2 = "tmp/fetch" ascii //weight: 1
        $x_1_3 = "actionHandler/ajax_network_diagnostic_tools.php" ascii //weight: 1
        $x_1_4 = "smartdomuspad/modules/reporting/track_import_export.php " ascii //weight: 1
        $x_1_5 = "view/IPV6/ipv6networktool/traceroute/ping.php" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_YC_2147762353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.YC!MTB"
        threat_id = "2147762353"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "cnc.devilsden.net/8UsA.sh" ascii //weight: 2
        $x_1_2 = "waninf=1_INTERNET_R_VID" ascii //weight: 1
        $x_1_3 = "/tmp/jno" ascii //weight: 1
        $x_1_4 = "boaform/admin/formPing" ascii //weight: 1
        $x_1_5 = "46.101.157.90/666.sh" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_1_*))) or
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_SD_2147808331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.SD!xp"
        threat_id = "2147808331"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "xp: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "U$eS:DZCjEmYxWpt" ascii //weight: 2
        $x_2_2 = "z7uNBc3 a2LT" ascii //weight: 2
        $x_2_3 = "4Q0yXlgAKP6i1VrO" ascii //weight: 2
        $x_2_4 = "/bin/busybox" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_V_2147816313_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.V!MTB"
        threat_id = "2147816313"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "knownBots" ascii //weight: 1
        $x_1_2 = "sendUDP" ascii //weight: 1
        $x_1_3 = "sendHTTP" ascii //weight: 1
        $x_1_4 = "dnsflood" ascii //weight: 1
        $x_1_5 = "enemybot" ascii //weight: 1
        $x_1_6 = {5b 6b 69 6c 6c 65 72 5d 20 6b 69 6c 6c 69 6e 67 3a 20 [0-3] 70 69 64 3a}  //weight: 1, accuracy: Low
        $x_5_7 = {63 64 20 2f 76 61 72 2f 72 75 6e 20 7c 7c 20 63 64 20 2f 6d 6e 74 20 7c 7c 20 63 64 20 2f 64 61 74 61 20 7c 7c 20 63 64 20 2f 72 6f 6f 74 20 7c 7c 20 63 64 20 2f 3b 20 77 67 65 74 20 68 74 74 70 3a 2f 2f 25 73 2f [0-9] 20 2d 4f 20 [0-9] 3b 20 62 75 73 79 62 6f 78 20 77 67 65 74 20 68 74 74 70 3a 2f 2f 25 73 2f [0-9] 20 2d 4f 20 [0-9] 3b 20 63 75 72 6c 20 68 74 74 70 3a 2f 2f 25 73 2f [0-9] 20 2d 4f 20 [0-9] 3b 20 63 68 6d 6f 64 20 37 37 37 20 [0-9] 3b 20 2e 2f [0-9] 3b 20 72 6d 20 2d 72 66}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 5 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_AA_2147817789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.AA"
        threat_id = "2147817789"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "qC8cVuGTnRH6cfv7sjcYPFv7guAmZxbQRc57fV77IUUj5b6wocpfFJPmHC" ascii //weight: 2
        $x_2_2 = "lXfYC7TFaCq5Hv982wuIiKcHlgFA0jEsW2OFQStO7x6zN9dBgayyWgvbk0L3lZClzJCmFG3GVNDFc2iTHNYy7gss8dHboBdeKE1VcblH1AxrVyiqokw2RYFvd4cd1QxyaHawwP6go9feBeHdlvMRDLbEbty3Py8yVT3UTjy3ZKONXmMNvURTUZTkeH37XT9H5JwH0vKB1Yw2rSY" ascii //weight: 2
        $x_1_3 = "/etc/config/resolv.conf" ascii //weight: 1
        $x_1_4 = "/etc/config/hosts" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_CC_2147817790_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.CC"
        threat_id = "2147817790"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {24 28 2f 62 69 6e 2f 62 75 73 79 62 6f 78 20 77 67 65 74 20 2d 67 20 [0-3] 2e [0-3] 2e [0-3] 2e [0-3] 20 2d 6c 20 2f 74 6d 70 2f [0-9] 20 2d 72 20 2f 78 3b 20 2f 62 69 6e 2f 62 75 73 79 62 6f 78 20 63 68 6d 6f 64 20 37 37 37 20 2a 20 2f 74 6d 70 2f 73 6b 65 72 65 3b 20 2f 74 6d 70 2f 73 6b 65 72 65 20 68 75 61 77 65 69 29}  //weight: 4, accuracy: Low
        $x_3_2 = "SERVZUXO" ascii //weight: 3
        $x_3_3 = "/var/Sofia" ascii //weight: 3
        $x_2_4 = "/system/system/bin/" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_4_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_DD_2147817791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.DD"
        threat_id = "2147817791"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "[scanner] Scanner process initialized. Scanning started" ascii //weight: 4
        $x_2_2 = "Attempting to brute found IP" ascii //weight: 2
        $x_2_3 = "[report] Send scan result to loader" ascii //weight: 2
        $x_2_4 = "lost connection with CNC" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_2_*))) or
            ((1 of ($x_4_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_FA_2147818206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.FA"
        threat_id = "2147818206"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DDoS-Attack" ascii //weight: 1
        $x_1_2 = "BOTKILL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_FF_2147818281_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.FF"
        threat_id = "2147818281"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "/x77/x35/x77/x75/x24/x20/x26/x75/x23/x28/x2A/x34/x2F/x27/x2B/x31/x2C/x2D/x37/x2A/x21/x76/x73/x35/x28/x22/x77/x34/x2E/x74/x77/x20/x73/x2F/x2A/x24/x75/x26/x28/x24/x32/x76/x3F/x72" ascii //weight: 5
        $x_5_2 = "/x20/x29/x73/x26/x76/x74/x27/x37/x37/x36/x36/x37/x32/x71/x30/x29/x28/x2C/x22/x35/x3F/x37/x37/x3F/x76/x20/x31/x3D/x76/x32/x28/x27/x74/x3F/x23/x74/x75/x29/x30/x77/x77/x31/x71/x24/x29/x35/x28/x33/x3F/x26" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Linux_Mirai_HH_2147818282_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HH"
        threat_id = "2147818282"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "/var/Sofia/" ascii //weight: 5
        $x_3_2 = "/bin/busybox dd if=/bin/busybox bs=" ascii //weight: 3
        $x_2_3 = "/bin/busybox chmod 777" ascii //weight: 2
        $x_2_4 = "/bin/busybox cat /proc/cpuinfo" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_II_2147818283_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.II"
        threat_id = "2147818283"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93" ascii //weight: 2
        $x_2_2 = "/root/#fuckwhitehats" ascii //weight: 2
        $x_2_3 = "gay fag white hats" ascii //weight: 2
        $x_2_4 = "Binded and listening on address" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Linux_Mirai_B_2147819270_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.B!xp"
        threat_id = "2147819270"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "xp: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "rm -rf /mnt/mydir" ascii //weight: 1
        $x_1_2 = "hmod 777 /mnt/mydir/" ascii //weight: 1
        $x_1_3 = "hlLjztqZ" ascii //weight: 1
        $x_1_4 = "npxXoudifFeEgGaACScs" ascii //weight: 1
        $x_1_5 = "YRF%6udCJFG" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Linux_Mirai_W_2147831779_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.W!MTB"
        threat_id = "2147831779"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {f4 13 02 b0 61 6a f4 1b c0 b0 60 8a f0 13 02 b0 40 22 44 00 f0 1b 00 b1 40 8a 50 73 05 f2}  //weight: 1, accuracy: High
        $x_1_2 = {f8 13 02 b0 ab e2 0a f4 e4 13 02 b0 61 6a e4 1b c0 b0 40 8a f8 1b 80 b0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_X_2147906333_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.X!MTB"
        threat_id = "2147906333"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "-r /vi/mips.bushido" ascii //weight: 5
        $x_5_2 = "/bin/busybox chmod 777 * /tmp/" ascii //weight: 5
        $x_1_3 = "POST /ctrlt/DeviceUpgrade_1 HTTP/1.1" ascii //weight: 1
        $x_1_4 = "loadURL>$(echo HUAWEIUPNP)</NewDownloadURL></u:Upgrade></s:Body></s:Envelope>" ascii //weight: 1
        $x_1_5 = "POST /cdn-cgi/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_Y_2147908958_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.Y!MTB"
        threat_id = "2147908958"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {3c 1c 00 05 27 9c ?? ?? 03 99 e0 21 27 bd ff e0 af bf 00 1c af b0 00 18 af bc 00 10 24 02 10 52 00 00 00 0c 8f 99 ?? ?? 10 e0 00 06 00 40 80 21 03 20 f8 09 00 00 00 00 8f bc 00 10 ac 50 00 00 24 02 ff ff 8f bf 00 1c 8f b0 00 18 03 e0 00 08 27 bd 00 20}  //weight: 5, accuracy: Low
        $x_5_2 = {10 00 00 07 00 a2 20 21 15 00 00 05 24 84 00 01 8c c2 00 00 00 00 00 00 24 42 00 01 ac c2 00 00 90 82 00 00}  //weight: 5, accuracy: High
        $x_1_3 = "3o1qdrmfp2juaibch6v8wg57esl0nt4k" ascii //weight: 1
        $x_1_4 = ".mdebug.abi32" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_AA_2147908960_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.AA!MTB"
        threat_id = "2147908960"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {b8 42 00 00 00 cd 80 89 c2 81 fa 00 f0 ff ff 76 0d b8 f8 ff ff ff f7 da 65 89 10 83 c8 ff}  //weight: 4, accuracy: High
        $x_4_2 = {8b 54 24 04 31 c0 80 3a 00 74 0e 90 8d 74 26 00 83 c0 01 80 3c 10 00 75 f7 f3 c3}  //weight: 4, accuracy: High
        $x_1_3 = "TCP\\rqMDKC" ascii //weight: 1
        $x_1_4 = "lcogqgptgp" ascii //weight: 1
        $x_1_5 = "post /cdn-cgi/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((2 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_AA_2147908960_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.AA!MTB"
        threat_id = "2147908960"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "main.fetchC2FileByID.deferwrap1" ascii //weight: 7
        $x_3_2 = "main.fetchC2FileByID" ascii //weight: 3
        $x_6_3 = "main.tcpFetchEncryptedFile" ascii //weight: 6
        $x_4_4 = "main.taskKillProc" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 1 of ($x_4_*))) or
            ((1 of ($x_7_*) and 1 of ($x_3_*))) or
            ((1 of ($x_7_*) and 1 of ($x_4_*))) or
            ((1 of ($x_7_*) and 1 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_LX_2147950973_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.LX!MTB"
        threat_id = "2147950973"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Kill bypass attempt" ascii //weight: 2
        $x_1_2 = "Kill blacklist" ascii //weight: 1
        $x_1_3 = "Missing fds" ascii //weight: 1
        $x_1_4 = "Kill new" ascii //weight: 1
        $x_1_5 = "Deleted" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAB_2147956705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAB!MTB"
        threat_id = "2147956705"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "31"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[udpbypass_flood] started: ('%d')" ascii //weight: 30
        $x_1_2 = "[syn_flood] started: ('%d')" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_AMTB_2147957847_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai!AMTB"
        threat_id = "2147957847"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "fuser -k -n tcp %d 2>/dev/null" ascii //weight: 1
        $x_1_2 = "NFnhiFSDfdsfFSD" ascii //weight: 1
        $x_1_3 = "[locker] fcntl F_GETFL" ascii //weight: 1
        $x_1_4 = "[locker] fcntl F_SETFL" ascii //weight: 1
        $x_1_5 = "npxXoudifFeEgGaACScs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_AMTB_2147957847_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai!AMTB"
        threat_id = "2147957847"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "wget http://%s/router.lblink-rep.sh" ascii //weight: 2
        $x_2_2 = "wget http://%s/dvr.lilin-rep.sh" ascii //weight: 2
        $x_3_3 = "boymoder.ddns.net" ascii //weight: 3
        $x_3_4 = "$(wget${IFS}http://%s/dvr.tvt-rep.sh" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_SK_2147959375_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.SK!AMTB"
        threat_id = "2147959375"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ecfafeab6ee7d642" ascii //weight: 1
        $x_1_2 = "%s/%s/%s.sh" ascii //weight: 1
        $x_1_3 = "*** %s ***: terminated" ascii //weight: 1
        $x_1_4 = "lock_file" ascii //weight: 1
        $x_1_5 = "/proc/cpuinfo" ascii //weight: 1
        $x_1_6 = "delete[]" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAC_2147960540_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAC!MTB"
        threat_id = "2147960540"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {00 74 30 74 61 6c 63 30 6e}  //weight: 30, accuracy: High
        $x_5_2 = "/bin/busybox FASTCAT" ascii //weight: 5
        $x_5_3 = "[%s:%d] sent ping to the cnc" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_HAD_2147960917_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAD!MTB"
        threat_id = "2147960917"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "talc0ntr0l" ascii //weight: 30
        $x_10_2 = "BOT_ID_NOT_" ascii //weight: 10
        $x_10_3 = "bytes from cnc" ascii //weight: 10
        $x_10_4 = "ejected by CNC" ascii //weight: 10
        $x_10_5 = "[%s:%d] OOM killer" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 3 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_HAE_2147961061_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAE!MTB"
        threat_id = "2147961061"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {25 2a 64 3a 20 25 36 34 5b 30 2d 39 41 2d 46 61 2d 66 5d 3a 25 2a 78 20 25 2a 73 20 25 2a 73 20 25 2a 73 20 25 2a 73 20 25 2a 73 20 25 2a 73 20 25 75 [0-128] 2f 70 72 6f 63 2f 6e 65 74 2f 74 63 70 00 00 00 2f 70 72 6f 63 2f 6e 65 74 2f 74 63 70 36 [0-128] 2f 6d 65 64 69 61 00 00 2f 6f 70 74 00 00 00 00 2f 2e 00 00 2e 2f 00 00 28 64 65 6c 65 74 65 64 29 00 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAF_2147961244_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAF!MTB"
        threat_id = "2147961244"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0e 34 b4 58 df 38 b5 79 c9 53 cd 19 cc 67 c8 88 45 f8 c8 ea 08 c2 10 f9 ee df 86 f9 e0 bb f8 f2}  //weight: 5, accuracy: High
        $x_12_2 = {12 ae cb 89 4d 9d 65 ac 6d 2f 1e 73 77 86 51 11}  //weight: 12, accuracy: High
        $x_15_3 = {74 7a 30 28 07 9a 93 dd a9 25 5c 62 53 47 fd ba}  //weight: 15, accuracy: High
        $x_13_4 = {35 39 1e 59 7f 4c 62 51 e3 0a e2 75 3e 64 db d3}  //weight: 13, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAG_2147961245_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAG!MTB"
        threat_id = "2147961245"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "105"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ShellLinux.Shell" ascii //weight: 10
        $x_20_2 = "ShellLinux.Exec_shell" ascii //weight: 20
        $x_15_3 = "ProcessLinux.sendBody" ascii //weight: 15
        $x_20_4 = "ProcessLinux.ProcessTask" ascii //weight: 20
        $x_15_5 = "client finished" ascii //weight: 15
        $x_20_6 = "/creack/pty.Start" ascii //weight: 20
        $x_5_7 = "httpAndTcp" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAK_2147961977_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAK!MTB"
        threat_id = "2147961977"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "exec -a '%s' %s" ascii //weight: 10
        $x_20_2 = "[+] Attack started" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAN_2147961978_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAN!MTB"
        threat_id = "2147961978"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "31"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%hhu.%hhu.%hhu.%hhu" ascii //weight: 1
        $x_10_2 = {00 65 78 70 6c 6f 69 74 00}  //weight: 10, accuracy: High
        $x_20_3 = "rrrrrrss/bin/sh" ascii //weight: 20
        $x_20_4 = {2e 6d 6f 6f 6f 2e 63 6f 6d 00 00 00 08 08 08 08 08 08 04 04 01 01 01 01 01 00 00 01 d0 43 de de d0 43 dc dc 72 72 72 72 72 72 73 73 2e}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_1_*))) or
            ((2 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_Mirai_HAQ_2147961979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAQ!MTB"
        threat_id = "2147961979"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "/root/cnc/bot/c.go" ascii //weight: 20
        $x_2_2 = "runtime.main.func2" ascii //weight: 2
        $x_3_3 = "goLookupIP" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAV_2147964512_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAV!MTB"
        threat_id = "2147964512"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {76 71 4d 57 50 41 47 02 67 4c 45 4b 4c 47 02 73 57 47 50 5b 22 00 00 00 51 4a 47 4e 4e 22 00 00 47 4c 43 40}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAW_2147964513_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAW!MTB"
        threat_id = "2147964513"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {00 41 45 50 4e 22 00 00 00 47 41 4a 4d 22 00 00 00 4f 4d 55 4c 56 22 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_A_2147964684_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.A!AMTB"
        threat_id = "2147964684"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "$(ls -l \"$pid/exe\")\" in *\"(deleted)\"*|*\"/.\"*) kill -9 \"${pid##*/}" ascii //weight: 1
        $x_1_2 = "/bin/busybox wget http://" ascii //weight: 1
        $x_1_3 = "/wget.sh -O -> wget;chmod 777 wget;./wget" ascii //weight: 1
        $x_1_4 = "tftp.sh -l -> tftp;chmod 777 tftp;./tftp" ascii //weight: 1
        $x_1_5 = "curl http://" ascii //weight: 1
        $x_1_6 = "/curl.sh -o -> curl;chmod 777 curl;./curl" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_DA_2147971067_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.DA!MTB"
        threat_id = "2147971067"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "rontab -l 2>/dev/null | grep -v '%s'; echo '*/15 * * * * %s >/dev/null 2>&1') | crontab - 2>/dev/nu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_GVB_2147975189_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.GVB!MTB"
        threat_id = "2147975189"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/proc/self/oom_score_adj" ascii //weight: 1
        $x_1_2 = "VapeBot has been executed" ascii //weight: 1
        $x_1_3 = "[kworker/u4:0]" ascii //weight: 1
        $x_1_4 = "/proc/self/exe" ascii //weight: 1
        $x_1_5 = "/proc/self/oom_adj" ascii //weight: 1
        $x_1_6 = "systemd-resolve-check" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_GVZ_2147975753_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.GVZ!MTB"
        threat_id = "2147975753"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "pool_url" ascii //weight: 1
        $x_1_2 = "wallet_address" ascii //weight: 1
        $x_1_3 = "pool_password" ascii //weight: 1
        $x_1_4 = "algo" ascii //weight: 1
        $x_1_5 = "threads" ascii //weight: 1
        $x_1_6 = "http://%s/bins/xmrig.%s" ascii //weight: 1
        $x_1_7 = "wget -q -O %s %s 2>/dev/null" ascii //weight: 1
        $x_1_8 = "curl -s -o %s %s 2>/dev/null" ascii //weight: 1
        $x_1_9 = "/dev/vboxguest" ascii //weight: 1
        $x_1_10 = "/sys/class/dmi/id/product_name" ascii //weight: 1
        $x_1_11 = "QEMU" ascii //weight: 1
        $x_1_12 = "eth0" ascii //weight: 1
        $x_1_13 = "08:00:27" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (10 of ($x*))
}

rule Trojan_Linux_Mirai_GV_2147975950_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.GV!MTB"
        threat_id = "2147975950"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Dfs`eeh&<'9)!Dhj`g}fza2)@g}le)Dhj)FZ)Q)89V88V? )Hyyel^lkB`}&?98'>'>)!BA]DE%)e`bl)Nljbf )_l{z`fg&0'8';)Zhoh{`&?98'>'>" ascii //weight: 1
        $x_1_2 = "Hjjly}3)}lq}&a}de%hyye`jh}`fg&qa}de\"qde%hyye`jh}`fg&qde2x49'0%`dhnl&~lky%#&#2x49'1" ascii //weight: 1
        $x_1_3 = "Jfg}lg}$]pyl3)hyye`jh}`fg&q$~~~$of{d$|{elgjfmlm" ascii //weight: 1
        $x_1_4 = "_:N=3)hyyel})gf})of|gm" ascii //weight: 1
        $x_1_5 = "qQqZe`jlqQqq_LNH'" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Linux_Mirai_MKA_2147980590_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.MKA!MTB"
        threat_id = "2147980590"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "boatnet-unit-v2" ascii //weight: 15
        $x_10_2 = "boat_mutex_v4" ascii //weight: 10
        $x_5_3 = "/tmp/.bot_updating" ascii //weight: 5
        $x_3_4 = "/data/gitea/.c2" ascii //weight: 3
        $x_2_5 = "/dev/shm/.upd_boat" ascii //weight: 2
        $x_1_6 = "xmrig" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_B_2147980886_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.B!AMTB"
        threat_id = "2147980886"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "wget -q -T 10 -O '%s' '%s' 2>/dev/null" ascii //weight: 1
        $x_1_2 = "http://104.168.4.206/bins.sh" ascii //weight: 1
        $x_1_3 = "curl -fsSL --max-time 15 -o '%s' '%s' 2>/dev/null" ascii //weight: 1
        $x_1_4 = "chmod 777 '%s' 2>/dev/null" ascii //weight: 1
        $x_1_5 = "killall -q $(basename %s) 2>/dev/null" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_AT_2147981641_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.AT!MTB"
        threat_id = "2147981641"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/tmp/log_de.log" ascii //weight: 10
        $x_4_2 = "p=%d HTTP/1.1" ascii //weight: 4
        $x_6_3 = "Host: %s:%d" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_AT_2147981641_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.AT!MTB"
        threat_id = "2147981641"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[bot] ejecutando: %s" ascii //weight: 3
        $x_2_2 = "[bot] EXEC payload vac" ascii //weight: 2
        $x_5_3 = "cmd\":\"ATTACK_RESULT\",\"payload\":\"%ld" ascii //weight: 5
        $x_6_4 = "cmd\":\"SCAN_RESULT\",\"payload\":\"%s" ascii //weight: 6
        $x_4_5 = "[persist] systemd user service instalado" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HAZ_2147981793_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HAZ!MTB"
        threat_id = "2147981793"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = "case \"$1\" in start) /tmp/.qv3b" ascii //weight: 5
        $x_3_2 = {62 75 73 79 62 6f 78 20 74 66 74 70 20 2d 67 20 2d 72 20 25 73 20 2d 6c 20 71 20 [0-21] 2e 77 6f 72 6b 2e 67 64}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_HBA_2147981794_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.HBA!MTB"
        threat_id = "2147981794"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "case \"$1\" in start) /tmp/.qv3b" ascii //weight: 10
        $x_4_2 = "busybox tftp" ascii //weight: 4
        $x_3_3 = "wget -O q http:/" ascii //weight: 3
        $x_2_4 = "chmod 777 q" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_Mirai_BA_2147984732_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/Mirai.BA!MTB"
        threat_id = "2147984732"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "Mirai"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/tmp/.xmrig" ascii //weight: 1
        $x_1_2 = "/tmp/.minerd" ascii //weight: 1
        $x_1_3 = "PAYLOAD raw" ascii //weight: 1
        $x_1_4 = "parsed wallet=" ascii //weight: 1
        $x_1_5 = "boatnet" ascii //weight: 1
        $x_1_6 = "mirai.arm" ascii //weight: 1
        $x_1_7 = "crypto-miner" ascii //weight: 1
        $x_1_8 = "payload.sh" ascii //weight: 1
        $x_1_9 = "run_xmrig" ascii //weight: 1
        $x_1_10 = "infect.sh" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

