from lxml import etree
def handle(xml):
    parser = etree.XMLParser(no_network=False, load_dtd=True, resolve_entities=True)
    return etree.fromstring(xml.encode(), parser)
