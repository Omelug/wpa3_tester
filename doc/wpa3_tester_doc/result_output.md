- resulsts are saved in [data](../../data)
- if run on  remote raspberry, need to be run `make results` before to fetch new data 

### report.md

- for all info from test
- mainly for debugging
- ReportGuard - helper for format markdown

### result.json (iface_info has result.txt)

- saving result for simple parsing
- rs.save_result(json)
- should be save in run_status, if possible

### result_overview (html)

- only info what is actually important for result
- html, because have table aggregation
- in [result_overview](../../result_overview) (separated target, `make `)
- HtmlGuard - heleper to format html 
- have same entry parsing like report in [visual](../../wpa3_test/src/visual)
- more info in overview [README.md](../../result_overview/README.md)