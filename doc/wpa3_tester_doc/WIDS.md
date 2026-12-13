Kismet (https://github.com/kismetwireless/kismet)
- have some default checks to catch weird behaviour during test and log alert 
- other custom rules in [wids](../../wids)
- `make get_alerts` `make get_alerts_rpi` for generate list of attacks and alert from tcpdump/tsahrk pcap: 
  - data from  data / tester_setup/raspberry_pi4/run/data (raspberry)
    - from <path to data>/<suite_data|test_data>/<... recursive ....>/<tshark|tcpdump>/attacker_capture.pcap
  - format - data to csv, generate html page for visualization
  - <path>,  <test_name>,  <observer>,  <attacker>
  
