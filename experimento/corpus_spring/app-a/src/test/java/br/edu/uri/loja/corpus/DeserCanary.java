package br.edu.uri.loja.corpus;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;

/**
 * Canário de desserialização para o par 502a (CWE-502).
 *
 * Classe Serializable que NÃO está na lista de permissão do filtro da versão corrigida. Seu
 * {@code readObject} marca um sinalizador estático. Se a aplicação constrói o objeto a partir dos
 * bytes recebidos, o sinalizador é ligado, o que prova que a desserialização de uma classe arbitrária
 * ocorreu (a falha). A versão corrigida rejeita a classe antes de construí-la, e o sinalizador fica
 * desligado. O canário não executa nenhuma ação perigosa.
 */
public class DeserCanary implements Serializable {

    private static final long serialVersionUID = 1L;

    static volatile boolean acionado = false;

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        acionado = true;
    }
}
