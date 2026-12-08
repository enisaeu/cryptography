python3 check/botan/src/scripts/kats_parser.py --input ./KATs --output ./KATs_botan_sogis | tee logs/kats_parser.log
list=`find KATs/ -type f -name "*.json" -exec basename '{}' \;  `
for item in $list ; do grep $item logs/kats_parser.log || echo NOK $item ; done | grep NOK | cut -f 2 -d ' ' | sort | tee logs/missing_kats.txt
