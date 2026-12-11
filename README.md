## Répartition P2P pour Secret Santa

L'objectif de cet algorithme est de créer une série de couple donneur, receveur de secret santa dans un environnement P2P (donc sans "serveur maître"). Dans notre cas, ce contexte est simulé par des processus Python.

Les contraintes principales sont :

- Aucun serveur "maître"
- Un abandon clair en cas de problème
- Un environnement 0-Confiance

Malgré nos efforts, cet algorithme n'est pas parfait :

- Les expéditeurs ne sont pas authentifiés (tous les messages devraient être signés)
- Possibilité d'une attaque par "Man in the middle" lors de l'échange des clés d'identités
- Pickle n'est pas terrible pour sérialiser des données sécurisées sur le réseau car son format est connu de tous et non-signé
- Les clés d'identités doivent être reconstruites à chaque tirage (sinon un rejeu est possible)
- Si un problème réseau survient et un paquet arrive en double, alors une erreur surviendra alors que ce n'est pas nécessaire

et probablement d'autres problématiques auxquelles nous n'avons pas pensé.

## Configuration et exécution

Ce programme se lance avec [uv](https://docs.astral.sh/uv/) installé et les commandes suivantes :

```bash
# As user
uv sync
uv run main.py
```

## Algorithme

0. Préparation
Chaque participant publie une paire de clés longues durées (id_pk_i, id_sk_i) sur un canal commun. Ces clés serviront de clés d'identités.

1. Pseudonymes anonymes (mixnet)

Chacun génère une paire de clés éphémère (pk_i, sk_i), qui servira de pseudonyme.
Chacun chiffre pk_i en oignon avec les clés longue durée de tous prise dans l'ordre alphabétique. 
Le participant 1 retire sa couche sur tous les oignons, les mélange et passe la liste à 2, et ainsi de suite jusqu'à 6.
Le résultat est une liste de 6 pseudonymes que plus personne ne peut relier à une identité. Il suffit qu'un seul participant soit honnête pour que ça tienne.
Vérification : chacun contrôle que son pk_i est dans la liste et qu'il n'y a ni doublon ni entrée en trop. Si quelqu'un a remplacé ou supprimé une entrée, la victime le voit, et on annule.

2. Aléa commun (commit-reveal)

Chacun  génère un nombre aléatoire r_i, puis publie l'engagement SHA256(r_i). Une fois tous les engagements reçus, les participants révèlent leur r_i.
On calcule seed = SHA256(r_1 ‖ … ‖ r_6). Personne ne peut choisir le résultat, puisque tout le monde s'est engagé avant de voir les autres valeurs.

3. Le tirage

On trie la liste de pseudonymes de façon déterministe à partir de seed.
La règle est simple : le pseudonyme en position j offre au pseudonyme en position j+1, et le dernier offre au premier.
Comme c'est un seul cycle, l'auto-tirage est impossible, et il n'y a pas non plus de sous-cyle fermées.
Tout le monde peut recalculer la liste. C'est cette liste publique qui sert de preuve de non-modification.

4. Révéler le destinataire à son Père Noël seulement

Chaque participant, en position j+1, prépare le message 
Enc_{pk_{i+1}}(
    Sig_{pp_i}(nom + pk_i) 
    + Sig_{pp_i}(seed + pk_i) 
    + nom
)

Les 6 messages sont publiés.
Chacun essaie de déchiffrer tous les messages, et un seul s'ouvre pour lui.
La signature éphémère prouve que le message vient bien du bon pseudonyme. La signature d'identité empêche quelqu'un de se faire passer pour une autre personne.

P.S.: quand le message chiffré est trop long, on utilise une clé AES-GCM, qu'on chiffre avec la clé publique du destinataire et on lui envoie le message chiffré et la clé AES-GCM chiffrée.

## Auteurs

[Romb38](https://github.com/Romb38/)
[TheLemniscat](https://github.com/TheLemniscat/)
