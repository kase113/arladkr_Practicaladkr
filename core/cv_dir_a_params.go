package core

import (
	"fmt"
	"math/big"
	"strings"
)

// CVDirAKappaReport summarizes the selected Direction-A prefix target k = kappa'
// and its union-bound hypergeometric fault-only inclusion failure bound min(1, n*C(f,k)/C(n-f,k)).
type CVDirAKappaReport struct {
	Target            string
	Kappa             int
	Population        int
	Faults            int
	EpochFailureBound *big.Rat
}

// ResolveCVDirAKappa computes the smallest k in [1, f+1] whose fault-only
// committee sampling union bound min(1, n*C(f, k)/C(n-f, k)) meets the requested
// statistical failure budget. When explicitKappa > 0, it validates [1, f+1] and
// reports its exact bound.
func ResolveCVDirAKappa(n, f int, target string, explicitKappa int) (CVDirAKappaReport, error) {
	if n <= 0 || f < 0 || n < 3*f+1 {
		return CVDirAKappaReport{}, fmt.Errorf("invalid Direction A parameters n=%d f=%d (require n >= 3f+1)", n, f)
	}
	population := n - f
	normalized := strings.ToLower(strings.TrimSpace(target))
	if normalized == "" {
		normalized = "smoke"
	}

	if explicitKappa > 0 {
		if explicitKappa > f+1 {
			return CVDirAKappaReport{}, fmt.Errorf("explicit Direction A kappa=%d exceeds f+1=%d", explicitKappa, f+1)
		}
		bound := cvDirAHypergeometricFailure(n, population, f, explicitKappa)
		return CVDirAKappaReport{
			Target: normalized, Kappa: explicitKappa, Population: population, Faults: f, EpochFailureBound: bound,
		}, nil
	}
	if explicitKappa < 0 {
		return CVDirAKappaReport{}, fmt.Errorf("negative Direction A kappa=%d", explicitKappa)
	}

	var budget *big.Rat
	switch normalized {
	case "smoke", "deterministic", "deterministic-inclusion":
		k := f + 1
		return CVDirAKappaReport{
			Target: normalized, Kappa: k, Population: population, Faults: f, EpochFailureBound: big.NewRat(0, 1),
		}, nil
	case "original":
		var err error
		budget, err = cvParseFailureTargetScalar("1e-10")
		if err != nil {
			return CVDirAKappaReport{}, err
		}
	case "high-assurance":
		_, _, parsed, err := cvResolveFailureBudgetScalar("high-assurance")
		if err != nil {
			return CVDirAKappaReport{}, err
		}
		budget = parsed
	default:
		parsed, err := cvParseFailureTargetScalar(normalized)
		if err != nil {
			return CVDirAKappaReport{}, fmt.Errorf("unsupported Direction A failure target %q: %w", target, err)
		}
		budget = parsed
	}

	for k := 1; k <= f+1; k++ {
		bound := cvDirAHypergeometricFailure(n, population, f, k)
		if bound.Cmp(budget) <= 0 {
			return CVDirAKappaReport{
				Target: normalized, Kappa: k, Population: population, Faults: f, EpochFailureBound: bound,
			}, nil
		}
	}
	return CVDirAKappaReport{}, fmt.Errorf("no Direction A kappa satisfies target %q at n=%d f=%d", target, n, f)
}

func cvDirAHypergeometricFailure(n, population, faults, k int) *big.Rat {
	if k > faults || faults <= 0 {
		return big.NewRat(0, 1)
	}
	num := new(big.Int).Mul(big.NewInt(int64(n)), binomial(faults, k))
	den := binomial(population, k)
	if num.Cmp(den) >= 0 {
		return big.NewRat(1, 1)
	}
	return new(big.Rat).SetFrac(num, den)
}

func cvDeriveDirAParams(cfg Config) (cvScalarParams, CVDirAKappaReport, error) {
	c := NormalizeConfig(cfg)
	if err := ValidateConfig(c); err != nil {
		return cvScalarParams{}, CVDirAKappaReport{}, err
	}
	oldCount := len(c.OldCommittee)
	newCount := len(c.NewCommittee)
	poolSize := oldCount - c.OldFaults
	// Component APDB locks require 2*q_lock - n_o >= f_o + 1 for root uniqueness across n_o = 3f_o + 2 (e.g., n=128, 512).
	apdbLockThreshold := poolSize
	if 2*apdbLockThreshold-oldCount < c.OldFaults+1 || apdbLockThreshold > oldCount {
		return cvScalarParams{}, CVDirAKappaReport{}, fmt.Errorf("Direction A APDB lock threshold fails quorum intersection")
	}
	if newCount-c.NewFaults <= 0 {
		return cvScalarParams{}, CVDirAKappaReport{}, fmt.Errorf("invalid Direction A new-committee threshold")
	}
	report, err := ResolveCVDirAKappa(oldCount, c.OldFaults, c.CVSamplingFailureTarget, c.Kappa)
	if err != nil {
		return cvScalarParams{}, CVDirAKappaReport{}, err
	}
	if _, _, _, err := cvProfile(cvChunkProfile{chunkBits: cvDefaultScalarChunkBits, maxComponents: report.Kappa}); err != nil {
		return cvScalarParams{}, CVDirAKappaReport{}, err
	}
	return cvScalarParams{
		oldFaults:                      c.OldFaults,
		newFaults:                      c.NewFaults,
		componentCount:                 report.Kappa,
		poolSize:                       poolSize,
		apdbLockThreshold:              apdbLockThreshold,
		decisionThreshold:              poolSize,
		recoveryThreshold:              c.OldFaults + 1,
		newShareDegree:                 newCount - c.NewFaults - 1,
		newShareThreshold:              newCount - c.NewFaults,
		proposerFailureBound:           report.EpochFailureBound,
		validatorSoundnessFailureBound: big.NewRat(0, 1),
		validatorLivenessFailureBound:  big.NewRat(0, 1),
		validatorCombinedFailureBound:  big.NewRat(0, 1),
		validatorFailureBound:          big.NewRat(0, 1),
	}, report, nil
}
