use crate::DomainError;

/// Pesos chilenos en unidad entera. Nunca negativo, nunca punto flotante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Clp(i64);

impl Clp {
    pub const ZERO: Self = Self(0);

    pub fn new(amount: i64) -> Result<Self, DomainError> {
        if amount < 0 {
            return Err(DomainError::NegativeAmount);
        }
        Ok(Self(amount))
    }

    #[must_use]
    pub const fn amount(self) -> i64 {
        self.0
    }

    pub fn checked_add(self, other: Self) -> Result<Self, DomainError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(DomainError::MoneyOverflow)
    }

    pub fn checked_sub(self, other: Self) -> Result<Self, DomainError> {
        let value = self
            .0
            .checked_sub(other.0)
            .ok_or(DomainError::MoneyOverflow)?;
        Self::new(value)
    }

    pub fn checked_mul(self, quantity: u32) -> Result<Self, DomainError> {
        self.0
            .checked_mul(i64::from(quantity))
            .map(Self)
            .ok_or(DomainError::MoneyOverflow)
    }

    pub fn checked_sum(amounts: impl IntoIterator<Item = Self>) -> Result<Self, DomainError> {
        amounts.into_iter().try_fold(Self::ZERO, Self::checked_add)
    }

    /// Porcentaje redondeado hacia arriba al peso siguiente.
    pub fn percentage(self, percent: u8) -> Result<Self, DomainError> {
        if !(1..=100).contains(&percent) {
            return Err(DomainError::InvalidPercentage);
        }
        // En i128 el producto no puede desbordar y el resultado nunca supera `self`.
        let value = (i128::from(self.0) * i128::from(percent) + 99) / 100;
        i64::try_from(value)
            .map(Self)
            .map_err(|_| DomainError::MoneyOverflow)
    }
}

/// El abono compromete al cliente: nunca cero ni simbólico.
pub const MIN_DEPOSIT_PERCENT: u8 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositRule {
    Fixed(Clp),
    Percentage(u8),
}

impl DepositRule {
    /// Si la regla se puede configurar para un servicio de este precio.
    pub fn check(self, price: Clp) -> Result<(), DomainError> {
        let enough = match self {
            Self::Fixed(amount) if amount > price => {
                return Err(DomainError::DepositExceedsTotal);
            }
            Self::Fixed(amount) => amount >= price.percentage(MIN_DEPOSIT_PERCENT)?,
            Self::Percentage(percent) if percent > 100 => {
                return Err(DomainError::InvalidPercentage);
            }
            Self::Percentage(percent) => percent >= MIN_DEPOSIT_PERCENT,
        };
        (enough && price > Clp::ZERO)
            .then_some(())
            .ok_or(DomainError::DepositTooLow)
    }

    /// Abono calculado sobre el total (servicio más extras). Si los extras dejan un monto fijo
    /// bajo el mínimo, sube hasta él.
    pub fn deposit_for(self, total: Clp) -> Result<Clp, DomainError> {
        let configured = match self {
            Self::Fixed(amount) if amount > total => {
                return Err(DomainError::DepositExceedsTotal);
            }
            Self::Fixed(amount) => amount,
            Self::Percentage(percent) => total.percentage(percent)?,
        };
        Ok(configured.max(total.percentage(MIN_DEPOSIT_PERCENT)?))
    }
}
