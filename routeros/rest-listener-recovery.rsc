# RouterOS 7.25.3. Set both port references to the local www-ssl port.
# Verify loopback access before importing. Run as one block over SSH.
{
:local label "OpenVPN portal REST listener recovery"
:if ([:len [/tool/netwatch/find where comment=$label]] != 0) do={ :error "REST monitor already installed" }
:if ([:len [/system/scheduler/find where name="portal-rest-recovery"]] != 0) do={ :error "REST scheduler already installed" }
/tool/netwatch/add comment=$label host=127.0.0.1 type=tcp-conn port=8443 interval=30s timeout=5s startup-delay=2m
# Scheduler needs policy to persist the counters between runs on RouterOS 7.25.3.
/system/scheduler/add name="portal-rest-recovery" interval=30s policy=read,write,test,policy on-event={
    :global portalRestFailures
    :global portalRestLastRestart
    :local probe [/tool/netwatch/find where comment="OpenVPN portal REST listener recovery" and !disabled and host="127.0.0.1" and type="tcp-conn"]
    :if ([:len $probe] != 1 || [/tool/netwatch/get $probe status] != "down") do={
        :set portalRestFailures 0
        :return 0
    }

    :local serviceId [/ip/service/find where name="www-ssl" and !dynamic and !disabled and vrf="main" and port=8443]
    :if ([:len $serviceId] != 1 || [/tool/netwatch/get $probe port] != [/ip/service/get $serviceId port]) do={
        :set portalRestFailures 0
        :return 0
    }
    :local nowUp [/system/resource/get uptime]
    :if ($nowUp < 2m) do={ :return 0 }
    :if ([:typeof $portalRestLastRestart] = "time" && ($nowUp - $portalRestLastRestart) < 30m) do={ :return 0 }

    # Confirm a refused socket locally. Any HTTP response (including 401),
    # timeout, TLS error or unrecognized fetch error breaks the failure streak.
    :local refused false
    :local sslPort [/ip/service/get $serviceId port]
    :onerror reason in={
        /tool/fetch url=("https://127.0.0.1:" . $sslPort . "/rest/system/resource") check-certificate=no duration=3s output=none
    } do={
        :set refused ([:typeof [:find $reason "Connection refused"]] = "num")
    }
    :if (!$refused) do={
        :set portalRestFailures 0
        :return 0
    }
    :if ([:typeof $portalRestFailures] != "num") do={ :set portalRestFailures 0 }
    :set portalRestFailures ($portalRestFailures + 1)
    :if ($portalRestFailures < 3) do={ :return 0 }
    :set portalRestFailures 0
    :if ([:len [/ip/service/find where name="www-ssl" and connection]] > 0) do={ :return 0 }
    :if ([:len [/ip/service/find where name="www-ssl" and !dynamic and !disabled and vrf="main" and port=$sslPort]] != 1) do={ :return 0 }

    :set portalRestLastRestart $nowUp
    :log warning "Portal REST: three local refusals, restarting www-ssl"
    /ip/service/disable $serviceId
    :onerror enableError in={
        /ip/service/enable $serviceId
    } do={
        :delay 1s
        /ip/service/enable $serviceId
    }
}
}
