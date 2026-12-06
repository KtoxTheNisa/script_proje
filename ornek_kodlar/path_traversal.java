import java.io.File;
import java.nio.file.Files;

public class RaporIndirici {
    private static final String BASE_DIR = "/var/app/raporlar/";

    public byte[] raporOku(String dosyaAdi) throws Exception {
        File hedef = new File(BASE_DIR + dosyaAdi);
        return Files.readAllBytes(hedef.toPath());
    }
}
