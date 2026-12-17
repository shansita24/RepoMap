from lxml import etree
def handle(xml):
    parser = etree.XMLParser(no_network=True, load_dtd=False, resolve_entities=False)
    return etree.fromstring(xml.encode(), parser)
