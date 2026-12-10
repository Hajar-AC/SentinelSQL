
import pandas as pd
import numpy as np

from sklearn.model_selection import StratifiedGroupKFold


def split_mendeley_dataset(
    df,
    feature_columns,
    test_size=0.20,
    random_state=42,
    deduplicate=True
):
    """
    Prépare le dataset Mendeley.

    deduplicate=True :
        Supprime les profils numériques identiques
        ayant le même label.

    Les profils identiques sont toujours regroupés
    avant le découpage afin d'éviter les fuites.
    """

    data = df.copy()

    data[feature_columns] = data[
        feature_columns
    ].replace([np.inf, -np.inf], np.nan)

    data = data.dropna(
        subset=feature_columns + ["label"]
    ).copy()

    data["group_key"] = pd.util.hash_pandas_object(
        data[feature_columns],
        index=False
    ).astype(str)

    # Identifier les profils ayant des labels contradictoires.
    label_counts = data.groupby(
        "group_key"
    )["label"].nunique()

    conflicting = label_counts[
        label_counts > 1
    ].index

    conflicting_rows = data[
        data["group_key"].isin(conflicting)
    ]

    data = data[
        ~data["group_key"].isin(conflicting)
    ].copy()

    # Déduplication facultative.
    if deduplicate:
        data = data.drop_duplicates(
            subset=feature_columns + ["label"]
        )

    # Séparation groupée.
    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=random_state
    )

    train_idx, test_idx = next(
        splitter.split(
            data[feature_columns],
            data["label"],
            groups=data["group_key"]
        )
    )

    train_df = data.iloc[train_idx].copy()
    test_df = data.iloc[test_idx].copy()

    assert set(train_df["group_key"]).isdisjoint(
        set(test_df["group_key"])
    )

    print("\n===== PREPARATION MENDELEY =====")
    print("Déduplication :", deduplicate)
    print("Profils contradictoires supprimés :",
          len(conflicting_rows))
    print("Train :", len(train_df))
    print("Test :", len(test_df))

    return train_df, test_df
