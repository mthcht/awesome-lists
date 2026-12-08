rule Trojan_Linux_GreedyRat_A_2147983719_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/GreedyRat.A!AMTB"
        threat_id = "2147983719"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "GreedyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "dhcp.pansy.pw" ascii //weight: 3
        $x_3_2 = "ipfly.supbox.xyz" ascii //weight: 3
        $x_3_3 = "BUILD_INTERNAL_ZT_NETWORK_ID=4afed48f95b93266" ascii //weight: 3
        $x_3_4 = "wg-dhcp-client/client.BUILD" ascii //weight: 3
        $x_2_5 = "mqtt.MqttRequest" ascii //weight: 2
        $x_2_6 = "baymax_v1" ascii //weight: 2
        $x_2_7 = "rm cloudPhone" ascii //weight: 2
        $x_2_8 = "HTTPProxy" ascii //weight: 2
        $x_1_9 = "qemu.QemuVM" ascii //weight: 1
        $x_1_10 = "main.prebuilt_binary" ascii //weight: 1
        $x_1_11 = "socks5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 3 of ($x_2_*) and 3 of ($x_1_*))) or
            ((3 of ($x_3_*) and 4 of ($x_2_*) and 1 of ($x_1_*))) or
            ((4 of ($x_3_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            ((4 of ($x_3_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

