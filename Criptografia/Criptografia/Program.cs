using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

class CryptoAES
{
    
    public static byte[] GerarChaveAES()
    {
        using (Aes aes = Aes.Create())
        {
            aes.KeySize = 256;
            aes.GenerateKey();
            return aes.Key;
        }
    }

    
    public static byte[] GerarIV()
    {
        using (Aes aes = Aes.Create())
        {
            aes.GenerateIV();
            return aes.IV;
        }
    }

    
    public static void CriptografarArquivo(string caminhoEntrada, string caminhoSaida, byte[] chave, byte[] iv)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = chave;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using (FileStream fsEntrada = new FileStream(caminhoEntrada, FileMode.Open))
            using (FileStream fsSaida = new FileStream(caminhoSaida, FileMode.Create))
            using (CryptoStream cs = new CryptoStream(fsSaida, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                fsEntrada.CopyTo(cs);
            }
        }
    }

    
    public static string DescriptografarBytesParaTexto(byte[] dadosCriptografados, byte[] chave, byte[] iv)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = chave;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using (MemoryStream ms = new MemoryStream(dadosCriptografados))
            using (CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
            using (StreamReader sr = new StreamReader(cs, Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }
    }
}

class Program
{
    static void Main()
    {
        string arquivoOriginal = "texto.txt";
        string arquivoCriptografado = "texto_encrypted.aes";
        string arquivoDescriptografado = "texto_decrypted.txt";

        
        byte[] chave = CryptoAES.GerarChaveAES();
        byte[] iv = CryptoAES.GerarIV();

        Console.WriteLine("Criptografando arquivo...");
        CryptoAES.CriptografarArquivo(arquivoOriginal, arquivoCriptografado, chave, iv);

        Console.WriteLine("Descriptografando arquivo...");
        CryptoAES.DescriptografarBytesParaTexto(File.ReadAllBytes(arquivoCriptografado), chave, iv);

        Console.WriteLine("Processo concluído!");

        
        Console.WriteLine("\nChave AES (Base64):");
        Console.WriteLine(Convert.ToBase64String(chave));

        Console.WriteLine("\nIV (Base64):");
        Console.WriteLine(Convert.ToBase64String(iv));

        
        byte[] dadosCriptografados = File.ReadAllBytes(arquivoCriptografado);

        string textoCriptoBase64 = Convert.ToBase64String(dadosCriptografados);
        Console.WriteLine("\nTexto criptografado (Base64):");
        Console.WriteLine(textoCriptoBase64);


        
        Console.WriteLine("\n--- Descriptografar com chave/IV fornecidos ---");

        Console.Write("Digite a chave AES (Base64): ");
        string chaveInput = Console.ReadLine();

        Console.Write("Digite o IV (Base64): ");
        string ivInput = Console.ReadLine();

        Console.Write("Digite o texto criptografado (Base64): ");
        string textoCriptoInput = Console.ReadLine();

        try
        {
            byte[] chaveBytes = Convert.FromBase64String(chaveInput);
            byte[] ivBytes = Convert.FromBase64String(ivInput);
            byte[] dadosCriptoBytes = Convert.FromBase64String(textoCriptoInput);

            string textoDescriptografado = CryptoAES.DescriptografarBytesParaTexto(dadosCriptoBytes, chaveBytes, ivBytes);

            Console.WriteLine("\n--- Texto descriptografado ---");
            Console.WriteLine(textoDescriptografado);
        }
        catch (Exception ex)
        {
            Console.WriteLine("Erro na descriptografia: " + ex.Message);
        }
    }
}
