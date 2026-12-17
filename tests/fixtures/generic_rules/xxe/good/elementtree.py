import defusedxml.ElementTree as ET


def handle(request):
    xml_data = request.data
    tree = ET.fromstring(xml_data)
    return tree
