import ziran.Stream;
import ziran.Values;

public class StreamCheck {
    public static void main(String[] args) {
        var hash = Stream.createSha256();
        hash.update(Values.array(97));
        hash.update(Values.array(98, 99));
        var actual = Stream.encodeHex(hash.finish());
        if (!Values.equal(actual,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
            throw new RuntimeException("SHA-256 stream");
        }
        hash.close();
        System.out.println("PASS: Java SHA-256 stream");
    }
}
