using System.Xml;

public class InvoiceXmlReader
{
    public XmlDocument ParseUploadedXml(string xmlPayload)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xmlPayload);
        return doc;
    }
}
