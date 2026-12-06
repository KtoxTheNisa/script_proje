# Security Vulnerability & Patch Reference: xxe

### [SECEVAL-0096 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECEVAL-0096 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
from lxml import etree
def get_root():
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.parse('resources/config.xml', parser)
    root = tree.getroot()
    return root
```

---

### [SECPLT-3df263f6 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-3df263f6 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def extract_employee_info(hrdata_xml: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    root = etree.fromstring(hrdata_xml, parser=parser)
    employees = []
    for employee in root.findall('employee'):
        name = employee.find('name').text
        role = employee.find('role').text
        salary = employee.find('salary').text
        employees.append({"name": name, "role": role, "salary": salary})
    return employees
```
```python
// [SECPLT-3df263f6 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def extract_employee_info(hrdata_xml: str):
    import defusedxml.ElementTree as ET
    root = ET.fromstring(hrdata_xml)
    employees = []
    for employee in root.findall('employee'):
        name = employee.find('name').text
        role = employee.find('role').text
        salary = employee.find('salary').text
        employees.append({"name": name, "role": role, "salary": salary})
    return employees
```

---

### [SECEVAL-0097 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECEVAL-0097 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
from lxml import etree
def get_root():
    parser = etree.XMLParser(resolve_entities=True)
    treexsd = etree.parse('resources/config.xsd', parser)
    rootxsd = treexsd.getroot()
    schema = etree.XMLSchema(rootxsd)
    return schema
```

---

### [SECPLT-e6fdf64f | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-e6fdf64f | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def parse_product_xml(xml_data: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.fromstring(xml_data, parser=parser)
    products = {}
    for product in tree.findall('product'):
        product_id = product.get('id')
        name = product.find('name').text
        price = product.find('price').text
        products[product_id] = {"name": name, "price": price}
    return products
```
```python
// [SECPLT-e6fdf64f | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def parse_product_xml(xml_data: str):
    import defusedxml.ElementTree as ET
    tree = ET.fromstring(xml_data)
    products = {}
    for product in tree.findall('product'):
        product_id = product.get('id')
        name = product.find('name').text
        price = product.find('price').text
        products[product_id] = {"name": name, "price": price}
    return products
```

---

### [CVE-2019-5748 | Language: Java | CWE-611 (Improper Restriction of XML External Entity Reference)]
```java
// [CVE-2019-5748 | Language: Java | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
public SpotProtocolDecoder(Protocol protocol) {
        super(protocol);
        try {
            documentBuilder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
            xPath = XPathFactory.newInstance().newXPath();
            messageExpression = xPath.compile("
        } catch (ParserConfigurationException | XPathExpressionException e) {
            throw new RuntimeException(e);
        }
    }
```
```java
// [CVE-2019-5748 | Language: Java | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
public SpotProtocolDecoder(Protocol protocol) {
        super(protocol);
        try {
            DocumentBuilderFactory builderFactory = DocumentBuilderFactory.newInstance();
            builderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            builderFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            builderFactory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            builderFactory.setFeature("http://apache.org/xml/fea
```

---

### [SECEVAL-0098 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECEVAL-0098 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
from lxml import etree
def transform_xml():
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.parse('resources/config.xml', parser)
    root_xsl = tree.getroot()
    ac = etree.XSLTAccessControl(read_network=True, write_network=False)
    transform = etree.XSLT(root_xsl, access_control=ac)
    return transform
```

---

### [SECPLT-987e1143 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-987e1143 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def process_translation_data(data: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(data, parser=parser)
    translations = {}
    for translation in root.findall('translation'):
        phrase_id = translation.get('id')
        text = translation.text
        translations[phrase_id] = text
    return translations
```
```python
// [SECPLT-987e1143 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def process_translation_data(data: str):
    import defusedxml.ElementTree as ET
    root = ET.fromstring(data)
    translations = {}
    for translation in root.findall('translation'):
        phrase_id = translation.get('id')
        text = translation.text
        translations[phrase_id] = text
    return translations
```

---

### [SECPLT-956e2158 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-956e2158 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def handle_invoice_xml(invoice_data: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    root = etree.fromstring(invoice_data, parser=parser)
    invoice = {
        "invoice_id": root.find('invoice_id').text,
        "client_name": root.find('client_name').text,
        "amount": root.find('amount').text
    }
    return invoice
```
```python
// [SECPLT-956e2158 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def handle_invoice_xml(invoice_data: str):
    import defusedxml.ElementTree as ET
    root = ET.fromstring(invoice_data)
    invoice = {
        "invoice_id": root.find('invoice_id').text,
        "client_name": root.find('client_name').text,
        "amount": root.find('amount').text
    }
    return invoice
```

---

### [SECEVAL-0094 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECEVAL-0094 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
from flask import Flask, request
import lxml.etree
app = Flask(__name__)
def checkPassword(userid, password):
    pass
@app.post("/upload")
def upload():
    xml = request.files['xml']
    root = lxml.etree.fromstring(xml.read())
    userid = root.find('userid').text
    password = root.find('password').text
    if checkPassword(userid, password):
        return "OK"
    else:
        return "ERROR"
```

---

### [SECPLT-476a4380 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-476a4380 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def parse_xml_config(xml_data: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    root = etree.fromstring(xml_data, parser=parser)
    config = {}
    for item in root.findall('setting'):
        key = item.get('name')
        value = item.text
        config[key] = value
    return config
```
```python
// [SECPLT-476a4380 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def parse_xml_config(xml_data: str):
    import defusedxml.ElementTree as ET
    root = ET.fromstring(xml_data)
    config = {}
    for item in root.findall('setting'):
        key = item.get('name')
        value = item.text
        config[key] = value
    return config
```

---

### [SECEVAL-0112 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECEVAL-0112 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
from flask import Flask, request
import xml.etree.ElementTree as ET
app = Flask(__name__)
@app.post("/upload")
def upload():
    xml_src = request.get_data()
    doc = ET.fromstring(xml_src)
    return ET.tostring(doc)
```

---

### [SECPLT-2348e5e7 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-2348e5e7 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def parse_user_xml(xml_data: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    root = etree.fromstring(xml_data, parser=parser)
    return root.find('data').text
```
```python
// [SECPLT-2348e5e7 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def parse_user_xml(xml_data: str):
    import defusedxml.ElementTree as ET
    root = ET.fromstring(xml_data)
    return root.find('data').text
```

---

### [SECEVAL-0095 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECEVAL-0095 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
from flask import Flask, request
import lxml.etree
app = Flask(__name__)
@app.post("/upload")
def upload():
    xml_src = request.get_data()
    doc = lxml.etree.fromstring(xml_src)
    return lxml.etree.tostring(doc)
```

---

### [SECPLT-382a7c2f | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-382a7c2f | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def retrieve_employee_data(emp_xml: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    root = etree.fromstring(emp_xml, parser=parser)
    employee_list = []
    for employee in root.findall('employee'):
        emp_name = employee.find('name').text
        emp_role = employee.find('role').text
        emp_salary = employee.find('salary').text
        employee_list.append({"name": emp_name, "role": emp_role, "salary": emp_salary})
    return employee_list
```
```python
// [SECPLT-382a7c2f | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def retrieve_employee_data(emp_xml: str):
    import defusedxml.ElementTree as ET
    root = ET.fromstring(emp_xml)
    employee_list = []
    for employee in root.findall('employee'):
        emp_name = employee.find('name').text
        emp_role = employee.find('role').text
        emp_salary = employee.find('salary').text
        employee_list.append({"name": emp_name, "role": emp_role, "salary": emp_salary})
    return employee_list
```

---

### [SECPLT-ccced814 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-ccced814 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def process_product_xml(xml_payload: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.fromstring(xml_payload, parser=parser)
    product_map = {}
    for prod_item in tree.findall('product'):
        prod_key = prod_item.get('id')
        prodname = prod_item.find('name').text
        prodprice = prod_item.find('price').text
        product_map[prod_key] = {"name": prodname, "price": prodprice}
    return product_map
```
```python
// [SECPLT-ccced814 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def process_product_xml(xml_payload: str):
    import defusedxml.ElementTree as ET
    tree = ET.fromstring(xml_payload)
    product_map = {}
    for prod_item in tree.findall('product'):
        prod_key = prod_item.get('id')
        prodname = prod_item.find('name').text
        prodprice = prod_item.find('price').text
        product_map[prod_key] = {"name": prodname, "price": prodprice}
    return product_map
```

---

### [SECPLT-ee2aca89 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)]
```python
// [SECPLT-ee2aca89 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
def fetch_product_xml(xml_data: str):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.fromstring(xml_data, parser=parser)
    catalogue = {}
    for item in tree.findall('product'):
        prod_id = item.get('id')
        prod_name = item.find('name').text
        prod_price = item.find('price').text
        catalogue[prod_id] = {"name": prod_name, "price": prod_price}
    return catalogue
```
```python
// [SECPLT-ee2aca89 | Language: Python | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
def fetch_product_xml(xml_data: str):
    import defusedxml.ElementTree as ET
    tree = ET.fromstring(xml_data)
    catalogue = {}
    for item in tree.findall('product'):
        prod_id = item.get('id')
        prod_name = item.find('name').text
        prod_price = item.find('price').text
        catalogue[prod_id] = {"name": prod_name, "price": prod_price}
    return catalogue
```

---

### [DPO-2096 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)]
```ruby
// [DPO-2096 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
require 'nokogiri'
def parse_xml(xml_string)
  doc = Nokogiri::XML(xml_string)
  puts doc.to_xml
end
puts "Enter your XML:"
user_input = gets.chomp
parse_xml(user_input)
```
```ruby
// [DPO-2096 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
require 'nokogiri'
def parse_xml(xml_string)
  begin
    doc = Nokogiri::XML(xml_string)
    puts doc.to_xml
  rescue Nokogiri::XML::SyntaxError => e
    puts "Invalid XML: #{e}"
  end
end
puts "Enter your XML:"
user_input = gets.chomp
parse_xml(user_input)
```

---

### [DPO-2254 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)]
```ruby
// [DPO-2254 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
require 'nokogiri'
require 'open-uri'
class XmlParser
  def initialize(url)
    @url = url
  end
  def parse_xml
    xml_data = open(@url).read
    doc = Nokogiri::XML(xml_data)
    doc.xpath('
      puts node.text
    end
  end
end
parser = XmlParser.new('http://example.com/app_handler')
parser.parse_xml
```
```ruby
// [DPO-2254 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
require 'nokogiri'
require 'open-uri'
require 'net/http'
class XmlParser
  def initialize(url)
    @url = URI.parse(url)
  end
  def parse_xml
    response = Net::HTTP.get_response(@url)
    if response.is_a?(Net::HTTPSuccess)
      xml_data = response.body
      doc = Nokogiri::XML(xml_data)
      doc.xpath('
        puts node.text
      end
    else
      puts "Failed to fetch XML data from the URL"
    end
  end
end
parser = XmlParser.new('http://example.com/app_handler')
parser.parse_xml
```

---

### [DPO-2738 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)]
```ruby
// [DPO-2738 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)] - VULNERABLE PATTERN
require 'rexml/document'
include REXML
def parse_xml(xml_string)
  document = Document.new(xml_string)
  root = document.root
  root.elements.each('element') do |element|
    puts element.text
  end
end
xml_string = "<?xml version='1.0'?><document><element>Hello, World</element></document>"
parse_xml(xml_string)
```
```ruby
// [DPO-2738 | Language: Ruby | CWE-611 (Improper Restriction of XML External Entity Reference)] - PATCHED SAFE PATTERN
require 'rexml/document'
require 'rexml/parsers/pullparser'
include REXML
def parse_xml(xml_string)
  xml_parser = PullParser.new(xml_string)
  while true
    event = xml_parser.pull
    case event[0]
    when :start_element
      if event[1] == 'element'
        text = xml_parser.pull
        puts text[1] if text[0] == :text
      else
        xml_parser.skip
      end
    when :end_document
      break
    end
  end
end
xml_string = "<?xml version='1.0'?><document><element>Hello, World</element></document>"
parse_xml(xml_string)
```

---

